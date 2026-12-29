/**
 * Dual-mode bridge:
 * 1. Inside KernelSU / KernelSU-Next / APatch WebView (`window.ksu` present):
 *    Talks to root-only `0600` Unix Domain Socket via `/data/adb/modules/fricap/bin/fricapctl`
 *    using `ksu.exec` (RPC) and `ksu.spawn` (JSONL live stream) — zero open TCP ports
 *    and zero HTTPS Mixed Content errors on `https://mui.kernelsu.org`.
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
    const parts = [CTL_BIN, '--socket', SOCK_PATH, 'call', method.toUpperCase(), shellQuote(path)];
    if (body !== undefined) {
      parts.push(shellQuote(JSON.stringify(body)));
    }
    const res = await ksuExec(parts.join(' '));
    if (res.errno !== 0) {
      throw new Error(res.stderr.trim() || `fricapctl exited with ${res.errno}`);
    }
    const trimmed = res.stdout.trim();
    if (!trimmed) {
      return {} as T;
    }
    return JSON.parse(trimmed) as T;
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
      // Merge running PIDs from daemon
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

export function subscribeEvents(onEvent: (ev: { event: string; data: unknown }) => void): () => void {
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
              onEvent(JSON.parse(trimmed));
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
    try {
      window.ksu.spawn(
        '/data/adb/modules/fricap/bin/fricap',
        JSON.stringify(['ctl', '--socket', SOCK_PATH, 'stream']),
        '{}',
        cbName,
      );
    } catch {
      /* ignore */
    }
    return () => {
      delete window[cbName];
    };
  }

  // Browser WebSocket fallback
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${proto}//${location.host}/api/ws`);
  ws.onmessage = (e) => {
    try {
      onEvent(JSON.parse(e.data));
    } catch {
      /* ignore */
    }
  };
  return () => {
    ws.close();
  };
}
