pub mod config;
pub mod events;
pub mod handshake;
pub mod probe;
pub mod backend;
pub mod ecapture_backend;

#[cfg(all(feature = "frida-devkit", target_os = "android"))]
pub mod real_backend;

pub use config::{AgentConfig, CapturePreset, DeviceMode, QuicCaptureMode, CaptureSessionOptions};
pub use events::{AgentEvent, CallerFrame, CallerStackEvent, DatalogEvent, LifecycleEvent, RequestContextEvent};
pub use handshake::{
    anti_reply_json, build_graceful_detach_rpc, config_batch_reply_json, is_rpc_response_for,
    parse_agent_envelope, HandshakeRequest,
};
pub use probe::{LibraryHint, ProbeReport, probe_apk_bytes, probe_package_installed, probe_pid_maps};
pub use backend::{CaptureBackend, CaptureHandle, SessionRuntimeEvent};
pub use ecapture_backend::{EcaptureBackend, detect_ecapture_binary, detect_ebpf_uprobe_support};
