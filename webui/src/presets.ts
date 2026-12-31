import { AgentConfig, PresetId } from './types';

export interface PresetDescriptor {
  id: PresetId;
  title: string;
  badge: string;
  description: string;
  enableTcpdump?: boolean;
  ebpfTextSource?: 'pcapng' | 'hook';
  config: Partial<AgentConfig>;
}

export const DEFAULT_AGENT_CONFIG: AgentConfig = {
  offsets: null,
  patterns: null,
  socket_tracing: false,
  default_fd: false,
  pcap_enabled: true,
  keylog_enabled: true,
  experimental: false,
  protocol_select: 'tls',
  install_lsass_hook: false,
  use_modern: false,
  library_scan_enabled: false,
  ohttp_enabled: true,
  quic_capture_mode: 'stream',
  quic_only: false,
  quic_egress_headers_layer: 'auto',
  debug_output: false,
  no_loader_hook: false,
  spawned: false,
  stealth_loader: false,
  pairip_safe: false,
  probe: false,
  force_anchor_locator: false,
  attribute_sdk: true,
  full_capture: false,
  anti_root: false,
};

/** Pure-eBPF presets (actually mapped to eCapture text_source & tcpdump options). */
export const EBPF_PRESETS: PresetDescriptor[] = [
  {
    id: 'standard',
    title: '标准 eBPF 明文抓包',
    badge: '推荐 · pcapng',
    description: '内核 uprobe 提取 TLS 密钥 + 完整五元组流重组，HTTP/1.1 & HTTP/2 全明文直出，免装证书、免疫加固壳。',
    enableTcpdump: false,
    ebpfTextSource: 'pcapng',
    config: { ...DEFAULT_AGENT_CONFIG },
  },
  {
    id: 'pairip_safe',
    title: '零干扰纯 Hook 模式',
    badge: '零网卡挂钩',
    description: '仅在用户态 SSL_read/write 挂载 eBPF uprobe，完全不触碰网卡 TC 队列，零网络延迟，适合游戏与敏感网络。',
    enableTcpdump: false,
    ebpfTextSource: 'hook',
    config: { ...DEFAULT_AGENT_CONFIG },
  },
  {
    id: 'full_pcapng',
    title: 'Wireshark 全流量自解密',
    badge: 'PCAPNG + DSB',
    description: '同步启动内置 tcpdump 录制原始网卡包，并自动将 TLS 密钥块（DSB）写入单个 .pcapng，Wireshark 打开即解密。',
    enableTcpdump: true,
    ebpfTextSource: 'pcapng',
    config: { ...DEFAULT_AGENT_CONFIG, full_capture: true },
  },
];

/** Legacy Frida presets (only shown if binary was compiled with `--features frida-devkit`). */
export const PRESETS: PresetDescriptor[] = [
  {
    id: 'standard',
    title: '标准明文抓包',
    badge: '推荐',
    description: 'TLS 明文 + Keylog + Java 请求上下文 SDK 归因，适合大多数原生/OkHttp/WebView 应用。',
    enableTcpdump: false,
    config: {
      ...DEFAULT_AGENT_CONFIG,
    },
  },
  {
    id: 'flutter_cronet_quic',
    title: 'Flutter / Cronet / QUIC',
    badge: '增强',
    description: '自动加载 BoringSSL 特征码，开启 Modern 管道、QUIC/HTTP3 与 defaultFD 回退。',
    enableTcpdump: false,
    config: {
      ...DEFAULT_AGENT_CONFIG,
      default_fd: true,
      use_modern: true,
      quic_capture_mode: 'app-api',
      experimental: true,
      socket_tracing: true,
    },
  },
  {
    id: 'full_pcapng',
    title: 'Wireshark 全流量自解密',
    badge: 'PCAPNG',
    description: '联动内置 tcpdump 抓原始网卡包 + 嵌入 DSB 密钥块，Wireshark 打开单文件直看明文。',
    enableTcpdump: true,
    config: {
      ...DEFAULT_AGENT_CONFIG,
      pcap_enabled: false,
      keylog_enabled: true,
      full_capture: true,
    },
  },
  {
    id: 'pairip_safe',
    title: '加固兼容 / 防崩溃',
    badge: 'PairIP-Safe',
    description: '最小化符号级 Keylog Hook，跳过 loader trampoline 与特征扫描，提升加固应用稳定性。',
    enableTcpdump: false,
    config: {
      ...DEFAULT_AGENT_CONFIG,
      pairip_safe: true,
      no_loader_hook: true,
      ohttp_enabled: false,
      attribute_sdk: false,
      use_modern: false,
    },
  },
];

export function formatBytes(n: number): string {
  if (!n || n <= 0) return '0 B';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export function formatTimeShort(epochSec?: number | null): string {
  if (!epochSec || !Number.isFinite(epochSec)) return '';
  const d = new Date(epochSec * 1000);
  const pad = (v: number) => String(v).padStart(2, '0');
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatDuration(startSec?: number, endSec?: number | null): string {
  if (!startSec) return '';
  const end = endSec || Date.now() / 1000;
  const sec = Math.max(0, Math.round(end - startSec));
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${m}m ${s}s`;
}

export function severityColor(sev?: string): string {
  switch (sev) {
    case 'critical':
      return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
    case 'high':
      return 'bg-orange-500/20 text-orange-300 border-orange-500/40';
    case 'medium':
      return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
    case 'low':
      return 'bg-sky-500/20 text-sky-300 border-sky-500/40';
    default:
      return 'bg-slate-700/50 text-slate-300 border-slate-600/40';
  }
}

export function statusColor(code: number): string {
  if (code >= 500) return 'text-rose-400';
  if (code >= 400) return 'text-amber-400';
  if (code >= 300) return 'text-sky-400';
  if (code >= 200) return 'text-emerald-400';
  return 'text-slate-400';
}

export function methodBadge(method: string): string {
  switch (method.toUpperCase()) {
    case 'GET':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
    case 'POST':
      return 'bg-sky-500/15 text-sky-300 border-sky-500/30';
    case 'PUT':
    case 'PATCH':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/30';
    case 'DELETE':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/30';
    default:
      return 'bg-slate-700/50 text-slate-300 border-slate-600/40';
  }
}
