/**
 * Dual-mode bridge:
 * 1. Inside KernelSU / KernelSU-Next / APatch WebView (`window.ksu` present):
 *    Talks to root-only `0600` Unix Domain Socket via `/data/adb/modules/fricap/bin/fricap`
 *    using `ksu.exec` (RPC, with stdin piping for large bodies) and a singleton
 *    `ksu.spawn` JSONL live stream — zero open TCP ports, zero Mixed Content errors,
 *    and guaranteed cleanup of stream child processes.
 * 2. In regular browsers (`adb forward` or `fricap dev-server`):
 *    Falls back to standard `fetch` + `WebSocket`.
 */

interface KsuGlobal {
  exec: (cmd: string, options: string, callbackName: string) => void;
  spawn?: (cmd: string, args: string, options: string, callbackName: string) => void;
  toast?: (msg: string) => void;
  fullScreen?: (enable: boolean) => void;
  listPackages?: (type: string) => string;
  getPackagesInfo?: (packages: string) => string;
}

declare global {
  interface Window {
    ksu?: KsuGlobal;
    [key: string]: unknown;
  }
}

const CTL_BIN = '/data/adb/modules/fricap/bin/fricap ctl';
const SOCK_PATH = '/data/adb/fricap/run/fricapd.sock';
const STREAM_PID_FILE = '/data/adb/fricap/run/webui_stream.pid';

let cbCounter = 0;

export function isKernelSU(): boolean {
  return typeof window !== 'undefined' && typeof window.ksu?.exec === 'function';
}

export function ksuToast(msg: string): void {
  if (window.ksu?.toast) {
    try {
      window.ksu.toast(msg);
      return;
    } catch {
      /* ignore */
    }
  }
  console.log('[friCap]', msg);
}

export function ksuFullScreen(enabled: boolean): void {
  if (window.ksu?.fullScreen) {
    try {
      window.ksu.fullScreen(enabled);
    } catch {
      /* ignore */
    }
  }
}

function shellQuote(arg: string): string {
  return `'${arg.replace(/'/g, `'\\''`)}'`;
}

export function ksuExec(cmd: string): Promise<{ errno: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const ksu = window.ksu;
    if (!ksu?.exec) {
      resolve({ errno: 1, stdout: '', stderr: 'not in KernelSU WebView' });
      return;
    }
    const cbName = `__fricap_cb_${Date.now()}_${++cbCounter}`;
    window[cbName] = (errno: number, stdout: string, stderr: string) => {
      delete window[cbName];
      resolve({ errno, stdout: stdout || '', stderr: stderr || '' });
    };
    try {
      ksu.exec(cmd, '{}', cbName);
    } catch (e) {
      delete window[cbName];
      resolve({ errno: 1, stdout: '', stderr: String(e) });
    }
  });
}

export async function apiRequest<T = unknown>(
  method: string,
  path: string,
  body?: unknown,
): Promise<T> {
  if (isKernelSU()) {
    const upper = method.toUpperCase();
    let cmd: string;
    if (body !== undefined) {
      const jsonStr = JSON.stringify(body);
      if (jsonStr.length > 16384) {
        // Pipe large payloads via stdin heredoc to avoid hitting Android ARG_MAX
        let delim = `__FRICAP_EOF_${Date.now()}__`;
        while (jsonStr.includes(delim)) {
          delim += '_X';
        }
        cmd = `${CTL_BIN} --socket ${SOCK_PATH} call ${upper} ${shellQuote(path)} - <<'${delim}'\n${jsonStr}\n${delim}`;
      } else {
        cmd = `${CTL_BIN} --socket ${SOCK_PATH} call ${upper} ${shellQuote(path)} ${shellQuote(jsonStr)}`;
      }
    } else {
      cmd = `${CTL_BIN} --socket ${SOCK_PATH} call ${upper} ${shellQuote(path)}`;
    }
    const res = await ksuExec(cmd);
    if (res.errno !== 0) {
      throw new Error(res.stderr.trim() || `fricapctl exited with ${res.errno}`);
    }
    const trimmed = res.stdout.trim();
    if (!trimmed) {
      return {} as T;
    }
    const parsed = JSON.parse(trimmed);
    if (parsed && parsed.ok === false && parsed.error) {
      throw new Error(parsed.error);
    }
    return parsed as T;
  }

  const resp = await fetch(path, {
    method,
    headers: body !== undefined ? { 'Content-Type': 'application/json' } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await resp.text();
  if (!text) return {} as T;
  const parsed = JSON.parse(text);
  if (!resp.ok && parsed?.error) {
    throw new Error(parsed.error);
  }
  return parsed as T;
}

export async function listInstalledPackages(): Promise<
  Array<{ packageName: string; appLabel: string; isSystem: boolean; running: boolean; pids: number[]; uid: number }>
> {
  if (isKernelSU() && window.ksu?.listPackages && window.ksu?.getPackagesInfo) {
    try {
      const rawUser = window.ksu.listPackages('user');
      const userPkgs = JSON.parse(rawUser || '[]') as string[];
      const rawAll = window.ksu.listPackages('system');
      const sysPkgs = JSON.parse(rawAll || '[]') as string[];
      const merged = [...new Set([...userPkgs, ...sysPkgs.slice(0, 60)])];
      const infoRaw = window.ksu.getPackagesInfo(JSON.stringify(merged));
      const infos = JSON.parse(infoRaw || '[]') as Array<{
        packageName: string;
        appLabel?: string;
        isSystem?: boolean;
        uid?: number;
        error?: string;
      }>;
      let runningMap: Record<string, number[]> = {};
      try {
        const daemonPkgs = await apiRequest<{ packages: Array<{ packageName: string; pids: number[] }> }>(
          'GET',
          '/api/packages',
        );
        for (const p of daemonPkgs.packages || []) {
          if (p.pids?.length) runningMap[p.packageName] = p.pids;
        }
      } catch {
        /* ignore */
      }
      return infos
        .filter((i) => !i.error)
        .map((i) => ({
          packageName: i.packageName,
          appLabel: i.appLabel || i.packageName.split('.').pop() || i.packageName,
          isSystem: Boolean(i.isSystem),
          running: Boolean(runningMap[i.packageName]?.length),
          pids: runningMap[i.packageName] || [],
          uid: i.uid || 0,
        }))
        .sort((a, b) => Number(b.running) - Number(a.running) || Number(a.isSystem) - Number(b.isSystem));
    } catch {
      /* fall through to daemon list */
    }
  }
  const data = await apiRequest<{
    packages: Array<{ packageName: string; appLabel: string; isSystem: boolean; running: boolean; pids: number[]; uid: number }>;
  }>('GET', '/api/packages');
  return data.packages || [];
}

export function getAppIconUrl(packageName: string): string | null {
  if (isKernelSU()) {
    return `ksu://icon/${packageName}`;
  }
  return null;
}

// Singleton event stream manager to prevent leaking multiple `ksu.spawn` child processes
type EventHandler = (ev: { event: string; data: unknown }) => void;
const streamListeners = new Set<EventHandler>();
let streamActive = false;
let streamTeardown: (() => void) | null = null;

function stopKsuStreamProcess(): void {
  if (!isKernelSU()) return;
  void ksuExec(
    `if [ -f ${STREAM_PID_FILE} ]; then P="$(cat ${STREAM_PID_FILE} 2>/dev/null)"; ` +
      `if [ -n "$P" ] && [ -r "/proc/$P/cmdline" ] && tr '\\0' ' ' < "/proc/$P/cmdline" 2>/dev/null | grep -q "fricap"; then ` +
      `kill -TERM "$P" 2>/dev/null || true; fi; rm -f ${STREAM_PID_FILE}; fi`,
  );
}

function ensureStreamStarted(): void {
  if (streamActive) return;
  streamActive = true;

  const dispatch = (ev: { event: string; data: unknown }) => {
    for (const fn of streamListeners) {
      try {
        fn(ev);
      } catch {
        /* ignore listener error */
      }
    }
  };

  if (isKernelSU() && window.ksu?.spawn) {
    const cbName = `__fricap_stream_${Date.now()}_${++cbCounter}`;
    let buffer = '';
    const obj: Record<string, unknown> = {
      stdout: {
        emit: (_name: string, chunk: string) => {
          buffer += chunk;
          const lines = buffer.split('\n');
          buffer = lines.pop() ?? '';
          for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed) continue;
            try {
              dispatch(JSON.parse(trimmed));
            } catch {
              /* ignore partial */
            }
          }
        },
      },
      stderr: { emit: () => {} },
      emit: () => {},
    };
    window[cbName] = obj;
    // Replace any previous stale stream child and record PID so cleanup can terminate it cleanly
    const wrapperScript =
      `if [ -f ${STREAM_PID_FILE} ]; then OLD="$(cat ${STREAM_PID_FILE} 2>/dev/null)"; ` +
      `if [ -n "$OLD" ] && [ -r "/proc/$OLD/cmdline" ] && tr '\\0' ' ' < "/proc/$OLD/cmdline" 2>/dev/null | grep -q "fricap"; then ` +
      `kill -TERM "$OLD" 2>/dev/null || true; fi; fi; ` +
      `echo $$ > ${STREAM_PID_FILE}; ` +
      `exec /data/adb/modules/fricap/bin/fricap ctl --socket ${SOCK_PATH} stream`;
    try {
      window.ksu.spawn('/system/bin/sh', JSON.stringify(['-c', wrapperScript]), '{}', cbName);
    } catch {
      /* ignore */
    }
    const onUnload = () => stopKsuStreamProcess();
    window.addEventListener('pagehide', onUnload);
    streamTeardown = () => {
      window.removeEventListener('pagehide', onUnload);
      delete window[cbName];
      stopKsuStreamProcess();
      streamActive = false;
      streamTeardown = null;
    };
    return;
  }

  // Browser WebSocket fallback
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${proto}//${location.host}/api/ws`);
  ws.onmessage = (e) => {
    try {
      dispatch(JSON.parse(e.data));
    } catch {
      /* ignore */
    }
  };
  streamTeardown = () => {
    ws.close();
    streamActive = false;
    streamTeardown = null;
  };
}

export function subscribeEvents(onEvent: EventHandler): () => void {
  streamListeners.add(onEvent);
  ensureStreamStarted();
  return () => {
    streamListeners.delete(onEvent);
    if (streamListeners.size === 0 && streamTeardown) {
      streamTeardown();
    }
  };
}
