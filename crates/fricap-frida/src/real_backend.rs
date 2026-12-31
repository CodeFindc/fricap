//! Real Android Frida Core DevKit backend (`libfrida-core.a`).
//!
//! Runs synchronous Frida operations on a dedicated OS thread so Tokio async
//! workers are never blocked, while Frida's internal GLib worker thread
//! dispatches signal callbacks (`message`, `detached`, `child-added`).

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use frida_devkit_sys::ffi::*;
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::backend::{AgentEventWrapper, CaptureBackend, CaptureHandle, SessionRuntimeEvent};
use crate::config::{CaptureSessionOptions, DeviceMode};
use crate::events::AgentEvent;
use crate::handshake::{
    anti_reply_json, build_graceful_detach_rpc, config_batch_reply_json, is_rpc_response_for,
    legacy_reply_json, parse_agent_envelope, AgentEnvelope, HandshakeRequest,
};

pub struct RealFridaBackend;

#[cfg(target_os = "android")]
fn ensure_android_selinux_patched() {
    static SELINUX_PATCHED: std::sync::Once = std::sync::Once::new();
    SELINUX_PATCHED.call_once(|| unsafe {
        info!("patching Android SELinux policy on demand via frida_selinux_patch_policy()");
        frida_selinux_patch_policy();
    });
}

impl RealFridaBackend {
    pub fn new() -> Self {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| unsafe {
            frida_init();
        });
        Self
    }

    pub fn frida_version() -> String {
        unsafe {
            let ptr = frida_version_string();
            if ptr.is_null() {
                "unknown".to_string()
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        }
    }
}

impl Default for RealFridaBackend {
    fn default() -> Self {
        Self::new()
    }
}

struct SharedControl {
    stop_requested: AtomicBool,
    rpc_seq: AtomicU64,
    rpc_waiters: Mutex<HashMap<u64, std::sync::mpsc::Sender<()>>>,
    ready_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    attached_pids: Mutex<Vec<u32>>,
    stop_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

struct ScriptCallbackCtx {
    // Tracked for diagnostics / multi-script correlation.
    _script_ptr: usize,
    cfg_reply: String,
    anti_reply: String,
    cfg: crate::config::AgentConfig,
    ctrl: Arc<SharedControl>,
    tx: mpsc::UnboundedSender<SessionRuntimeEvent>,
}

unsafe extern "C" fn drop_script_ctx(data: *mut c_void, _closure: *mut c_void) {
    if !data.is_null() {
        drop(Box::from_raw(data as *mut ScriptCallbackCtx));
    }
}

unsafe extern "C" fn on_script_message(
    script: *mut FridaScript,
    message: *const c_char,
    data: *mut GBytes,
    user_data: gpointer,
) {
    if user_data.is_null() || message.is_null() {
        return;
    }
    let ctx = &*(user_data as *const ScriptCallbackCtx);
    let msg_str = CStr::from_ptr(message).to_string_lossy();

    let payload_bytes = if !data.is_null() {
        let mut size: size_t_alias = 0;
        let ptr = g_bytes_get_data(data, &mut size);
        if !ptr.is_null() && size > 0 {
            Bytes::copy_from_slice(std::slice::from_raw_parts(ptr as *const u8, size))
        } else {
            Bytes::new()
        }
    } else {
        Bytes::new()
    };

    match parse_agent_envelope(&msg_str, payload_bytes) {
        AgentEnvelope::Handshake(req) => {
            // Reply directly on the exact FridaScript* that asked (critical under child gating).
            let reply = match req {
                HandshakeRequest::ConfigBatch => ctx.cfg_reply.as_str(),
                HandshakeRequest::Anti => ctx.anti_reply.as_str(),
                HandshakeRequest::Legacy(ch) => {
                    let s = legacy_reply_json(&ch, &ctx.cfg);
                    if let Ok(cstr) = CString::new(s) {
                        frida_script_post(script, cstr.as_ptr(), ptr::null_mut());
                    }
                    return;
                }
            };
            if let Ok(cstr) = CString::new(reply) {
                frida_script_post(script, cstr.as_ptr(), ptr::null_mut());
            }
        }
        AgentEnvelope::RpcResponse { id, .. } => {
            if let Some(tx) = ctx.ctrl.rpc_waiters.lock().remove(&id) {
                let _ = tx.send(());
            }
        }
        AgentEnvelope::DetachProgress(val) => {
            debug!(?val, "agent detach progress");
        }
        AgentEnvelope::Event(ev) => {
            if matches!(ev, AgentEvent::AgentReady) {
                if let Some(rtx) = ctx.ctrl.ready_tx.lock().take() {
                    let _ = rtx.send(());
                }
            }
            let _ = ctx
                .tx
                .send(SessionRuntimeEvent::Agent(AgentEventWrapper(ev)));
        }
        AgentEnvelope::Ignore => {}
    }
}

struct DetachedCallbackCtx {
    pid: u32,
    ctrl: Arc<SharedControl>,
    tx: mpsc::UnboundedSender<SessionRuntimeEvent>,
}

unsafe extern "C" fn drop_detached_ctx(data: *mut c_void, _closure: *mut c_void) {
    if !data.is_null() {
        drop(Box::from_raw(data as *mut DetachedCallbackCtx));
    }
}

unsafe extern "C" fn on_session_detached(
    _session: *mut FridaSession,
    reason: c_int,
    _crash: *mut c_void,
    user_data: gpointer,
) {
    if user_data.is_null() {
        return;
    }
    let ctx = &*(user_data as *const DetachedCallbackCtx);
    let reason_str = match reason {
        1 => "application-requested",
        2 => "process-replaced",
        3 => "process-terminated",
        4 => "connection-terminated",
        5 => "device-lost",
        _ => "unknown",
    };
    ctx.ctrl.attached_pids.lock().retain(|&p| p != ctx.pid);
    let _ = ctx.tx.send(SessionRuntimeEvent::ProcessDetached {
        pid: ctx.pid,
        reason: reason_str.to_string(),
    });
}

struct ChildAddedCallbackCtx {
    child_tx: std::sync::mpsc::Sender<(u32, String)>,
}

unsafe extern "C" fn drop_child_ctx(data: *mut c_void, _closure: *mut c_void) {
    if !data.is_null() {
        drop(Box::from_raw(data as *mut ChildAddedCallbackCtx));
    }
}

unsafe extern "C" fn on_child_added(
    _device: *mut FridaDevice,
    child: *mut FridaChild,
    user_data: gpointer,
) {
    if user_data.is_null() || child.is_null() {
        return;
    }
    let ctx = &*(user_data as *const ChildAddedCallbackCtx);
    let pid = frida_child_get_pid(child);
    let id_ptr = frida_child_get_identifier(child);
    let ident = if !id_ptr.is_null() {
        CStr::from_ptr(id_ptr).to_string_lossy().into_owned()
    } else {
        let path_ptr = frida_child_get_path(child);
        if !path_ptr.is_null() {
            CStr::from_ptr(path_ptr).to_string_lossy().into_owned()
        } else {
            format!("child-{pid}")
        }
    };
    let _ = ctx.child_tx.send((pid, ident));
}

/// Best-effort unfreeze for Android ROMs (ColorOS OplusHans, MIUI/HyperOS, AOSP CachedAppFreezer)
/// that freeze background apps seconds after switching to KernelSU WebUI.
#[cfg(target_os = "android")]
fn try_unfreeze_pid(pid: u32) {
    let Ok(cgroup_text) = std::fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
        return;
    };
    for line in cgroup_text.lines() {
        let mut parts = line.splitn(3, ':');
        let (_id, ctrl, rel) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
            parts.next().unwrap_or(""),
        );
        let trimmed = rel.trim().trim_start_matches('/');
        if ctrl.is_empty() && !trimmed.is_empty() {
            // cgroup v2: check pid cgroup and parent uid cgroup
            let mut cur = std::path::PathBuf::from("/sys/fs/cgroup").join(trimmed);
            for _ in 0..3 {
                let freeze_file = cur.join("cgroup.freeze");
                if let Ok(val) = std::fs::read_to_string(&freeze_file) {
                    if val.trim() == "1" {
                        info!(pid, path = %freeze_file.display(), "unfreezing cgroup v2 before attach");
                        let _ = std::fs::write(&freeze_file, "0");
                    }
                }
                if !cur.pop() || cur == std::path::Path::new("/sys/fs/cgroup") {
                    break;
                }
            }
        } else if ctrl == "freezer" && !trimmed.is_empty() {
            // cgroup v1 freezer: move PID back to root freezer cgroup
            info!(pid, group = %trimmed, "thawing cgroup v1 freezer before attach");
            let _ = std::fs::write("/dev/freezer/cgroup.procs", format!("{pid}\n"));
        }
    }
}

fn take_gerror(err: *mut GError) -> anyhow::Error {
    if err.is_null() {
        return anyhow!("unknown frida error");
    }
    unsafe {
        let msg = if (*err).message.is_null() {
            "frida error (null message)".to_string()
        } else {
            CStr::from_ptr((*err).message).to_string_lossy().into_owned()
        };
        g_error_free(err);
        anyhow!(msg)
    }
}

struct ActiveAttachment {
    pid: u32,
    session: *mut FridaSession,
    scripts: Vec<*mut FridaScript>,
}

/// Runs a blocking Frida sync call with a `GCancellable` that automatically cancels after `timeout`.
/// Prevents `frida_script_unload_sync` / `frida_session_detach_sync` from blocking forever if the
/// target process is frozen or deadlocked.
unsafe fn run_with_cancellable_timeout<F>(timeout: Duration, f: F)
where
    F: FnOnce(*mut GCancellable),
{
    let cancellable = g_cancellable_new();
    let cancel_ptr = cancellable as usize;
    // Extra ref for the watchdog thread so it never touches freed memory.
    g_object_ref(cancellable as gpointer);
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let _ = thread::Builder::new()
        .name("fricap-cancel-wd".to_string())
        .spawn(move || {
            if done_rx.recv_timeout(timeout).is_err() {
                g_cancellable_cancel(cancel_ptr as *mut GCancellable);
            }
            g_object_unref(cancel_ptr as gpointer);
        });
    f(cancellable);
    let _ = done_tx.send(());
    g_object_unref(cancellable as gpointer);
}

pub struct RealFridaHandle {
    ctrl: Arc<SharedControl>,
    done_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    thread: Mutex<Option<thread::JoinHandle<()>>>,
}

impl CaptureHandle for RealFridaHandle {
    fn stop(&self) -> Result<()> {
        self.ctrl.stop_requested.store(true, Ordering::SeqCst);
        if let Some(tx) = self.ctrl.stop_tx.lock().take() {
            let _ = tx.send(());
        }
        let finished = if let Some(rx) = self.done_rx.lock().take() {
            rx.recv_timeout(Duration::from_secs(5)).is_ok()
        } else {
            true
        };
        if let Some(handle) = self.thread.lock().take() {
            if finished {
                let _ = handle.join();
            } else {
                warn!("frida teardown exceeded 5s timeout; continuing session finalization in foreground");
            }
        }
        Ok(())
    }

    fn attached_pids(&self) -> Vec<u32> {
        self.ctrl.attached_pids.lock().clone()
    }
}

impl CaptureBackend for RealFridaBackend {
    fn name(&self) -> &'static str {
        "frida-devkit-native"
    }

    fn start(
        &self,
        mut options: CaptureSessionOptions,
        agent_js: String,
        memscan_js: Option<String>,
        custom_scripts_js: Vec<(String, String)>,
        tx: mpsc::UnboundedSender<SessionRuntimeEvent>,
    ) -> Result<Box<dyn CaptureHandle>> {
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let ctrl = Arc::new(SharedControl {
            stop_requested: AtomicBool::new(false),
            rpc_seq: AtomicU64::new(1),
            rpc_waiters: Mutex::new(HashMap::new()),
            ready_tx: Mutex::new(Some(ready_tx)),
            attached_pids: Mutex::new(Vec::new()),
            stop_tx: Mutex::new(Some(stop_tx)),
        });
        let ctrl_thread = Arc::clone(&ctrl);

        options.agent.spawned = options.spawn;

        let handle = thread::Builder::new()
            .name("fricap-frida".to_string())
            .spawn(move || {
                if let Err(err) = run_frida_session(
                    options,
                    agent_js,
                    memscan_js,
                    custom_scripts_js,
                    ctrl_thread,
                    stop_rx,
                    ready_rx,
                    tx.clone(),
                ) {
                    warn!(error = %err, "frida session terminated with error");
                    let _ = tx.send(SessionRuntimeEvent::Failed {
                        error: err.to_string(),
                    });
                }
                let _ = done_tx.send(());
            })
            .context("failed to spawn frida worker thread")?;

        Ok(Box::new(RealFridaHandle {
            ctrl,
            done_rx: Mutex::new(Some(done_rx)),
            thread: Mutex::new(Some(handle)),
        }))
    }
}

#[allow(clippy::too_many_arguments)]
fn run_frida_session(
    options: CaptureSessionOptions,
    agent_js: String,
    memscan_js: Option<String>,
    custom_scripts_js: Vec<(String, String)>,
    ctrl: Arc<SharedControl>,
    stop_rx: std::sync::mpsc::Receiver<()>,
    ready_rx: std::sync::mpsc::Receiver<()>,
    tx: mpsc::UnboundedSender<SessionRuntimeEvent>,
) -> Result<()> {
    unsafe {
        let manager = frida_device_manager_new();
        if manager.is_null() {
            return Err(anyhow!("frida_device_manager_new returned null"));
        }

        let mut err: *mut GError = ptr::null_mut();
        let device = match &options.device_mode {
            DeviceMode::Local => {
                #[cfg(target_os = "android")]
                ensure_android_selinux_patched();

                let d = frida_device_manager_find_device_by_type_sync(
                    manager,
                    FridaDeviceType::FRIDA_DEVICE_TYPE_LOCAL,
                    5000,
                    ptr::null_mut(),
                    &mut err,
                );
                if !err.is_null() || d.is_null() {
                    frida_unref(manager as gpointer);
                    return Err(take_gerror(err).context("failed to acquire local frida device"));
                }
                d
            }
            DeviceMode::Remote { address, token } => {
                let addr_c = CString::new(address.as_str())?;
                let opts = frida_remote_device_options_new();
                if let Some(tok) = token {
                    if !tok.is_empty() {
                        let tok_c = CString::new(tok.as_str())?;
                        frida_remote_device_options_set_token(opts, tok_c.as_ptr());
                    }
                }
                let d = frida_device_manager_add_remote_device_sync(
                    manager,
                    addr_c.as_ptr(),
                    opts,
                    ptr::null_mut(),
                    &mut err,
                );
                frida_unref(opts as gpointer);
                if !err.is_null() || d.is_null() {
                    frida_unref(manager as gpointer);
                    return Err(
                        take_gerror(err).context(format!("failed to connect remote frida at {address}"))
                    );
                }
                d
            }
            DeviceMode::Ebpf { .. } => {
                frida_unref(manager as gpointer);
                return Err(anyhow!("DeviceMode::Ebpf must be dispatched to EcaptureBackend"));
            }
        };

        let mut spawned_pids = Vec::new();
        let mut target_pids = options.target_pids.clone();

        if options.spawn {
            let pkg_c = CString::new(options.target_package.as_str())?;
            let mut serr: *mut GError = ptr::null_mut();
            let pid = frida_device_spawn_sync(
                device,
                pkg_c.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut serr,
            );
            if !serr.is_null() || pid == 0 {
                frida_unref(device as gpointer);
                frida_unref(manager as gpointer);
                return Err(take_gerror(serr).context(format!("failed to spawn {}", options.target_package)));
            }
            info!(pid, pkg = %options.target_package, "spawned target process");
            spawned_pids.push(pid);
            target_pids = vec![pid];
            let _ = tx.send(SessionRuntimeEvent::ProcessSpawned {
                pid,
                identifier: options.target_package.clone(),
            });
        } else if target_pids.is_empty() {
            // 1. On Android/Linux local mode, `/proc/<pid>/cmdline` contains the exact package name
            //    (whereas Frida's `frida_process_get_name()` returns the human-readable App Label).
            #[cfg(target_os = "android")]
            let use_proc_scan = match &options.device_mode {
                DeviceMode::Local => true,
                DeviceMode::Remote { address, .. } => {
                    address.starts_with("127.0.0.1:") || address.starts_with("localhost:")
                }
                DeviceMode::Ebpf { .. } => true,
            };
            #[cfg(target_os = "android")]
            if use_proc_scan {
                if let Ok(rd) = std::fs::read_dir("/proc") {
                    for entry in rd.flatten() {
                        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                            continue;
                        };
                        if let Ok(raw) = std::fs::read_to_string(entry.path().join("cmdline")) {
                            let cmd = raw.split('\0').next().unwrap_or("").trim();
                            if cmd.is_empty() {
                                continue;
                            }
                            let matches_main = cmd == options.target_package
                                || cmd.starts_with(&format!("{}:", options.target_package));
                            let matches_also = options.also_packages.iter().any(|ap| {
                                cmd == ap.as_str() || cmd.starts_with(&format!("{ap}:"))
                            });
                            if matches_main || matches_also {
                                target_pids.push(pid);
                            }
                        }
                    }
                }
            }

            // 2. Fallback / remote mode: resolve via Frida process enumeration
            if target_pids.is_empty() {
                let mut perr: *mut GError = ptr::null_mut();
                let plist = frida_device_enumerate_processes_sync(
                    device,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut perr,
                );
                if !perr.is_null() || plist.is_null() {
                    frida_unref(device as gpointer);
                    frida_unref(manager as gpointer);
                    return Err(take_gerror(perr).context("failed to enumerate processes"));
                }
                let count = frida_process_list_size(plist);
                for i in 0..count {
                    let proc_obj = frida_process_list_get(plist, i);
                    if proc_obj.is_null() {
                        continue;
                    }
                    let pid = frida_process_get_pid(proc_obj);
                    let name_ptr = frida_process_get_name(proc_obj);
                    if !name_ptr.is_null() {
                        let name = CStr::from_ptr(name_ptr).to_string_lossy();
                        let matches_main = name == options.target_package
                            || name.starts_with(&format!("{}:", options.target_package));
                        let matches_also = options
                            .also_packages
                            .iter()
                            .any(|ap| name == ap.as_str() || name.starts_with(&format!("{ap}:")));
                        if matches_main || matches_also {
                            target_pids.push(pid);
                        }
                    }
                    frida_unref(proc_obj as gpointer);
                }
                frida_unref(plist as gpointer);
            }
        }

        if target_pids.is_empty() {
            frida_unref(device as gpointer);
            frida_unref(manager as gpointer);
            return Err(anyhow!(
                "no running process found for {} (try enabling Spawn mode)",
                options.target_package
            ));
        }

        let cfg_reply = config_batch_reply_json(&options.agent);
        let anti_reply = anti_reply_json(options.agent.anti_root);
        let msg_sig = CString::new("message")?;
        let det_sig = CString::new("detached")?;
        let (child_tx, child_rx) = std::sync::mpsc::channel::<(u32, String)>();
        let mut child_handler_id: libc::c_ulong = 0;

        // Connect `child-added` BEFORE enabling child gating on any session so forked
        // subprocesses (e.g. WebView, renderer, push services) are never left permanently suspended.
        if options.child_gating {
            let child_sig = CString::new("child-added")?;
            let cctx = Box::into_raw(Box::new(ChildAddedCallbackCtx { child_tx }));
            child_handler_id = g_signal_connect_data(
                device as gpointer,
                child_sig.as_ptr(),
                Some(std::mem::transmute::<usize, unsafe extern "C" fn()>(
                    on_child_added as *const () as usize,
                )),
                cctx as gpointer,
                Some(drop_child_ctx),
                G_CONNECT_DEFAULT,
            );
        }

        let mut attachments: Vec<ActiveAttachment> = Vec::new();
        let mut attach_error: Option<anyhow::Error> = None;

        for pid in target_pids {
            #[cfg(target_os = "android")]
            if !options.spawn {
                try_unfreeze_pid(pid);
            }
            let mut aerr: *mut GError = ptr::null_mut();
            let session = frida_device_attach_sync(
                device,
                pid,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut aerr,
            );
            if !aerr.is_null() || session.is_null() {
                let err_val = take_gerror(aerr);
                warn!(pid, error = %err_val, "attach failed for pid");
                attach_error = Some(err_val);
                continue;
            }

            let dctx = Box::into_raw(Box::new(DetachedCallbackCtx {
                pid,
                ctrl: Arc::clone(&ctrl),
                tx: tx.clone(),
            }));
            g_signal_connect_data(
                session as gpointer,
                det_sig.as_ptr(),
                Some(std::mem::transmute::<usize, unsafe extern "C" fn()>(
                    on_session_detached as *const () as usize,
                )),
                dctx as gpointer,
                Some(drop_detached_ctx),
                G_CONNECT_DEFAULT,
            );

            if options.child_gating {
                let mut cg_err: *mut GError = ptr::null_mut();
                frida_session_enable_child_gating_sync(session, ptr::null_mut(), &mut cg_err);
                if !cg_err.is_null() {
                    debug!(error = %take_gerror(cg_err), "child gating unavailable");
                }
            }

            let mut scripts = Vec::new();

            // 1. Load user custom pre-hook scripts first
            for (name, src) in &custom_scripts_js {
                if let Ok(sc) = create_and_load_script(
                    session,
                    name,
                    src,
                    &msg_sig,
                    &cfg_reply,
                    &anti_reply,
                    &options.agent,
                    &ctrl,
                    &tx,
                ) {
                    scripts.push(sc);
                }
            }

            // 2. Load main friTap agent (QJS runtime)
            let main_script = match create_and_load_script(
                session,
                "fritap_agent",
                &agent_js,
                &msg_sig,
                &cfg_reply,
                &anti_reply,
                &options.agent,
                &ctrl,
                &tx,
            ) {
                Ok(sc) => sc,
                Err(e) => {
                    for sc in scripts {
                        frida_unref(sc as gpointer);
                    }
                    let mut derr: *mut GError = ptr::null_mut();
                    frida_session_detach_sync(session, ptr::null_mut(), &mut derr);
                    if !derr.is_null() {
                        let _ = take_gerror(derr);
                    }
                    frida_unref(session as gpointer);
                    attach_error = Some(e);
                    continue;
                }
            };
            scripts.push(main_script);

            // 3. Optional memory-scan agent
            if options.enable_memscan {
                if let Some(ref ms_src) = memscan_js {
                    if let Ok(ms_sc) = create_and_load_script(
                        session,
                        "fritap_memscan",
                        ms_src,
                        &msg_sig,
                        &cfg_reply,
                        &anti_reply,
                        &options.agent,
                        &ctrl,
                        &tx,
                    ) {
                        scripts.push(ms_sc);
                    }
                }
            }

            ctrl.attached_pids.lock().push(pid);
            let _ = tx.send(SessionRuntimeEvent::ProcessAttached {
                pid,
                name: options.target_package.clone(),
            });
            attachments.push(ActiveAttachment {
                pid,
                session,
                scripts,
            });
        }

        if attachments.is_empty() {
            // Never leave a freshly spawned app suspended on error.
            for pid in spawned_pids {
                let mut rerr: *mut GError = ptr::null_mut();
                frida_device_resume_sync(device, pid, ptr::null_mut(), &mut rerr);
                if !rerr.is_null() {
                    let _ = take_gerror(rerr);
                }
            }
            if child_handler_id != 0 {
                g_signal_handler_disconnect(device as gpointer, child_handler_id);
            }
            frida_unref(device as gpointer);
            frida_unref(manager as gpointer);
            return Err(attach_error.unwrap_or_else(|| anyhow!("failed to attach to any target PID")));
        }

        // In spawn mode, wait for `agent_ready` (bounded) before resuming so startup handshakes are hooked.
        if !spawned_pids.is_empty() {
            let _ = ready_rx.recv_timeout(Duration::from_secs(8));
            for pid in spawned_pids {
                let mut rerr: *mut GError = ptr::null_mut();
                frida_device_resume_sync(device, pid, ptr::null_mut(), &mut rerr);
                if !rerr.is_null() {
                    warn!(pid, error = %take_gerror(rerr), "resume warning");
                }
            }
        }

        // Wait until stop requested or all attached PIDs detached; actively attach & resume gated children.
        let start = Instant::now();
        let max_dur = options.duration_secs.map(Duration::from_secs);
        loop {
            while let Ok((child_pid, child_ident)) = child_rx.try_recv() {
                if !ctrl.stop_requested.load(Ordering::SeqCst) {
                    let mut cerr: *mut GError = ptr::null_mut();
                    let csession = frida_device_attach_sync(
                        device,
                        child_pid,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        &mut cerr,
                    );
                    if cerr.is_null() && !csession.is_null() {
                        let dctx = Box::into_raw(Box::new(DetachedCallbackCtx {
                            pid: child_pid,
                            ctrl: Arc::clone(&ctrl),
                            tx: tx.clone(),
                        }));
                        g_signal_connect_data(
                            csession as gpointer,
                            det_sig.as_ptr(),
                            Some(std::mem::transmute::<usize, unsafe extern "C" fn()>(
                                on_session_detached as *const () as usize,
                            )),
                            dctx as gpointer,
                            Some(drop_detached_ctx),
                            G_CONNECT_DEFAULT,
                        );
                        let mut cg_err: *mut GError = ptr::null_mut();
                        frida_session_enable_child_gating_sync(csession, ptr::null_mut(), &mut cg_err);
                        if !cg_err.is_null() {
                            let _ = take_gerror(cg_err);
                        }
                        match create_and_load_script(
                            csession,
                            "fritap_agent",
                            &agent_js,
                            &msg_sig,
                            &cfg_reply,
                            &anti_reply,
                            &options.agent,
                            &ctrl,
                            &tx,
                        ) {
                            Ok(sc) => {
                                ctrl.attached_pids.lock().push(child_pid);
                                let _ = tx.send(SessionRuntimeEvent::ProcessAttached {
                                    pid: child_pid,
                                    name: child_ident.clone(),
                                });
                                attachments.push(ActiveAttachment {
                                    pid: child_pid,
                                    session: csession,
                                    scripts: vec![sc],
                                });
                            }
                            Err(e) => {
                                debug!(pid = child_pid, error = %e, "child agent load failed; resuming child unhooked");
                                let mut derr: *mut GError = ptr::null_mut();
                                frida_session_detach_sync(csession, ptr::null_mut(), &mut derr);
                                if !derr.is_null() {
                                    let _ = take_gerror(derr);
                                }
                                frida_unref(csession as gpointer);
                            }
                        }
                    } else if !cerr.is_null() {
                        debug!(pid = child_pid, error = %take_gerror(cerr), "child attach failed; resuming child");
                    }
                }
                // Always resume gated child process so it is never left frozen.
                let mut rerr: *mut GError = ptr::null_mut();
                frida_device_resume_sync(device, child_pid, ptr::null_mut(), &mut rerr);
                if !rerr.is_null() {
                    debug!(pid = child_pid, error = %take_gerror(rerr), "child resume warning");
                }
            }

            if stop_rx.recv_timeout(Duration::from_millis(80)).is_ok() {
                break;
            }
            if ctrl.stop_requested.load(Ordering::SeqCst) {
                break;
            }
            if let Some(limit) = max_dur {
                if start.elapsed() >= limit {
                    break;
                }
            }
            if ctrl.attached_pids.lock().is_empty() {
                break;
            }
        }

        // Resume any remaining gated children queued right before shutdown.
        while let Ok((child_pid, _)) = child_rx.try_recv() {
            let mut rerr: *mut GError = ptr::null_mut();
            frida_device_resume_sync(device, child_pid, ptr::null_mut(), &mut rerr);
            if !rerr.is_null() {
                let _ = take_gerror(rerr);
            }
        }
        if child_handler_id != 0 {
            g_signal_handler_disconnect(device as gpointer, child_handler_id);
        }

        // Graceful teardown: unfreeze any ColorOS/ROM-frozen targets first, call `gracefulDetach`
        // RPC with bounded wait, then unload & detach using cancellable timeouts so stop never hangs.
        for att in attachments {
            #[cfg(target_os = "android")]
            try_unfreeze_pid(att.pid);

            let detached = frida_session_is_detached(att.session) != 0;
            for sc in att.scripts {
                if !detached {
                    #[cfg(target_os = "android")]
                    try_unfreeze_pid(att.pid);

                    let rpc_id = ctrl.rpc_seq.fetch_add(1, Ordering::Relaxed);
                    let (wtx, wrx) = std::sync::mpsc::channel();
                    ctrl.rpc_waiters.lock().insert(rpc_id, wtx);
                    if let Ok(rpc_c) = CString::new(build_graceful_detach_rpc(rpc_id)) {
                        frida_script_post(sc, rpc_c.as_ptr(), ptr::null_mut());
                        let _ = wrx.recv_timeout(Duration::from_secs(2));
                    }
                    ctrl.rpc_waiters.lock().remove(&rpc_id);

                    #[cfg(target_os = "android")]
                    try_unfreeze_pid(att.pid);

                    run_with_cancellable_timeout(Duration::from_millis(2000), |cancellable| {
                        let mut uerr: *mut GError = ptr::null_mut();
                        frida_script_unload_sync(sc, cancellable, &mut uerr);
                        if !uerr.is_null() {
                            debug!(pid = att.pid, error = %take_gerror(uerr), "script unload warning");
                        }
                    });
                }
                frida_unref(sc as gpointer);
            }
            if !detached {
                #[cfg(target_os = "android")]
                try_unfreeze_pid(att.pid);

                run_with_cancellable_timeout(Duration::from_millis(2000), |cancellable| {
                    let mut derr: *mut GError = ptr::null_mut();
                    frida_session_detach_sync(att.session, cancellable, &mut derr);
                    if !derr.is_null() {
                        debug!(pid = att.pid, error = %take_gerror(derr), "session detach warning");
                    }
                });
            }
            frida_unref(att.session as gpointer);
        }

        run_with_cancellable_timeout(Duration::from_millis(1500), |cancellable| {
            let mut cerr: *mut GError = ptr::null_mut();
            frida_device_manager_close_sync(manager, cancellable, &mut cerr);
            if !cerr.is_null() {
                debug!(error = %take_gerror(cerr), "device manager close warning");
            }
        });
        frida_unref(device as gpointer);
        frida_unref(manager as gpointer);

        let _ = tx.send(SessionRuntimeEvent::Stopped {
            reason: if ctrl.stop_requested.load(Ordering::SeqCst) {
                "stopped".to_string()
            } else {
                "target_exited".to_string()
            },
        });
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn create_and_load_script(
    session: *mut FridaSession,
    name: &str,
    source: &str,
    msg_sig: &CString,
    cfg_reply: &str,
    anti_reply: &str,
    cfg: &crate::config::AgentConfig,
    ctrl: &Arc<SharedControl>,
    tx: &mpsc::UnboundedSender<SessionRuntimeEvent>,
) -> Result<*mut FridaScript> {
    let opts = frida_script_options_new();
    let name_c = CString::new(name)?;
    frida_script_options_set_name(opts, name_c.as_ptr());
    frida_script_options_set_runtime(opts, FridaScriptRuntime::FRIDA_SCRIPT_RUNTIME_QJS);

    let src_c = CString::new(source).context("script source contains NUL byte")?;
    let mut err: *mut GError = ptr::null_mut();
    let script = frida_session_create_script_sync(
        session,
        src_c.as_ptr(),
        opts,
        ptr::null_mut(),
        &mut err,
    );
    frida_unref(opts as gpointer);
    if !err.is_null() || script.is_null() {
        return Err(take_gerror(err).context(format!("create_script failed for {name}")));
    }

    let ctx = Box::into_raw(Box::new(ScriptCallbackCtx {
        _script_ptr: script as usize,
        cfg_reply: cfg_reply.to_string(),
        anti_reply: anti_reply.to_string(),
        cfg: cfg.clone(),
        ctrl: Arc::clone(ctrl),
        tx: tx.clone(),
    }));
    g_signal_connect_data(
        script as gpointer,
        msg_sig.as_ptr(),
        Some(std::mem::transmute::<usize, unsafe extern "C" fn()>(
            on_script_message as *const () as usize,
        )),
        ctx as gpointer,
        Some(drop_script_ctx),
        G_CONNECT_DEFAULT,
    );

    let mut lerr: *mut GError = ptr::null_mut();
    frida_script_load_sync(script, ptr::null_mut(), &mut lerr);
    if !lerr.is_null() {
        frida_unref(script as gpointer);
        return Err(take_gerror(lerr).context(format!("script load failed for {name}")));
    }
    Ok(script)
}

#[allow(dead_code)]
fn _unused_check() {
    let _ = is_rpc_response_for;
}
