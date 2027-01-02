export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type PresetId = 'standard' | 'flutter_cronet_quic' | 'full_pcapng' | 'pairip_safe' | 'custom';

export interface DeviceMode {
  mode: 'local' | 'remote' | 'ebpf';
  address?: string;
  token?: string;
  interface?: string;
  text_source?: 'pcapng' | 'hook';
  libssl?: string;
}

export interface AgentConfig {
  offsets?: string | null;
  patterns?: string | null;
  socket_tracing: boolean;
  default_fd: boolean;
  pcap_enabled: boolean;
  keylog_enabled: boolean;
  experimental: boolean;
  protocol_select: string;
  install_lsass_hook: boolean;
  use_modern: boolean;
  library_scan_enabled: boolean;
  ohttp_enabled: boolean;
  quic_capture_mode: 'stream' | 'app-api';
  quic_only: boolean;
  quic_egress_headers_layer: string;
  debug_output: boolean;
  no_loader_hook: boolean;
  spawned: boolean;
  stealth_loader: boolean;
  pairip_safe: boolean;
  probe: boolean;
  force_anchor_locator: boolean;
  attribute_sdk: boolean;
  full_capture: boolean;
  anti_root: boolean;
}

export interface CaptureSessionOptions {
  target_package: string;
  target_uid?: number | null;
  target_pids: number[];
  also_packages: string[];
  spawn: boolean;
  child_gating: boolean;
  preset: PresetId;
  device_mode: DeviceMode;
  agent: AgentConfig;
  enable_memscan: boolean;
  custom_scripts: string[];
  enable_tcpdump: boolean;
  tcpdump_interface?: string | null;
  tcpdump_bpf?: string | null;
  filter_infrastructure: boolean;
  duration_secs?: number | null;
  quic_fallback_tcp?: boolean;
  note: string;
}

export interface PhaseMarker {
  t: number;
  at: string;
  t_rel: number;
  label: string;
}

export interface SessionMeta {
  id: string;
  name: string;
  package: string;
  preset: string;
  state: 'running' | 'stopped' | 'failed';
  started_at: number;
  ended_at?: number | null;
  flow_count: number;
  key_count: number;
  finding_count: number;
  high_or_crit_count: number;
  total_bytes: number;
  detected_libraries: string[];
  attached_pids: number[];
  phases: PhaseMarker[];
  note: string;
  error?: string | null;
  disk_bytes: number;
  has_pcapng: boolean;
}

export interface PackageInfo {
  packageName: string;
  appLabel: string;
  isSystem: boolean;
  running: boolean;
  pids: number[];
  uid: number;
  userId?: number;
  isClone?: boolean;
}

export interface LibraryHint {
  name: string;
  category: string;
  note: string;
}

export interface ProbeReport {
  package: string;
  running_pids: number[];
  libraries: LibraryHint[];
  has_flutter: boolean;
  has_cronet: boolean;
  has_webview: boolean;
  has_conscrypt: boolean;
  has_pairip: boolean;
  has_signal: boolean;
  recommended_preset: PresetId;
  reasons: string[];
}

export interface FlowSummary {
  flow_id: string;
  flow_ref?: string;
  connection_id: string;
  src_addr: string;
  src_port: number;
  dst_addr: string;
  dst_port: number;
  state: string;
  started: number;
  ended: number;
  duration: number;
  transport: string;
  protocol: string;
  method: string;
  url: string;
  host: string;
  status_code: number;
  content_type: string;
  body_size: number;
  total_bytes: number;
  sdk?: string;
  sdk_category?: string;
  transport_kind?: string;
  finding_count: number;
  max_severity?: Severity;
  phase?: string;
  stream_id?: number;
}

export interface Finding {
  severity: Severity;
  title: string;
  description: string;
  source: string;
  category?: string;
  flow_id: string;
  flow_ref?: string;
  confidence: number;
  timestamp: number;
  evidence: Record<string, unknown>;
  metadata: Record<string, unknown>;
}

export interface BodyView {
  kind: 'empty' | 'json' | 'text' | 'grpc' | 'protobuf' | 'image';
  size: number;
  text?: string;
  json?: unknown;
  hexdump?: string;
  data_url?: string;
  grpc_frames?: Array<{ compressed: boolean; length: number; fields: PbField[]; raw_hex_preview: string }>;
  pb_fields?: PbField[];
  truncated?: boolean;
}

export interface PbField {
  field_number: number;
  wire_type: number;
  value: { kind: string; value: unknown };
}

export interface FlowDetail {
  flow: {
    flow_id: string;
    src_addr: string;
    src_port: number;
    dst_addr: string;
    dst_port: number;
    transport: string;
    detected_protocol: string;
    ssl_session_id: string;
    phase?: string;
    tls?: { library: string; sni: string; alpn: string; version: string; cipher: string };
    caller_stack?: {
      transport_module: string;
      thread_name: string;
      java_frames: string[];
      native_frames: Array<{ module: string; symbol: string }>;
    };
    attribution?: {
      transport?: { module: string; kind: string };
      originator?: { sdk: string; vendor: string; category: string };
      confidence?: string;
      source?: string;
    };
    request?: { method: string; url: string; host: string; protocol: string; headers: Record<string, string>; body_size: number };
    response?: { status_code: number; status_text: string; protocol: string; headers: Record<string, string>; body_size: number };
    ws_frames?: Array<{ direction: string; opcode: string; payload_len: number; preview: string; timestamp: number }>;
  };
  request_body?: BodyView | null;
  request_body_base64?: string | null;
  request_body_is_binary?: boolean;
  response_body?: BodyView | null;
  raw_hexdump: string;
  curl: string;
  findings: Finding[];
}

export interface ReplayResult {
  status_code: number;
  status_text: string;
  http_version: string;
  duration_ms: number;
  size_bytes: number;
  effective_url: string;
  remote_addr: string;
  headers: Record<string, string>;
  raw_header_blocks: string[];
  body: BodyView;
  body_base64?: string | null;
  curl: string;
}

export interface ExportResult {
  ok: boolean;
  path: string;
  format?: string;
  size_bytes: number;
  file_count: number;
  files?: string[];
}

export interface DigestReport {
  flows_total: number;
  total_bytes: number;
  party_breakdown: { first_party_flows: number; third_party_flows: number; tracker_flows: number };
  protocols: Record<string, number>;
  hosts: Array<{ host: string; flows: number; bytes: number; owner: string; category: string; party: string; transports: string[]; sdks: string[] }>;
  endpoints: Array<{ flow_ref: string; host: string; method: string; path: string; count: number; bytes: number; status_codes: Record<string, number>; body_keys: string[]; sdks: string[] }>;
  sdks: Array<{ sdk: string; vendor: string; category: string; flows: number; bytes: number }>;
  findings_total: number;
  findings_by_severity: Record<string, number>;
  findings_by_category: Record<string, number>;
  top_findings: Array<{ severity: Severity; source: string; category: string; title: string; count: number; sample_description: string; flow_refs: string[] }>;
}

export interface CanaryHit {
  label: string;
  kind: string;
  transform: string;
  flow_id: string;
  flow_ref: string;
  host: string;
  direction: string;
  location: string;
  snippet: string;
}

export interface DiffReport {
  label_a: string;
  label_b: string;
  flows_a: number;
  flows_b: number;
  added: Array<{ host: string; method: string; path: string; count: number; bytes: number }>;
  removed: Array<{ host: string; method: string; path: string; count: number; bytes: number }>;
  changed: Array<{
    before: { host: string; method: string; path: string; count: number; bytes: number };
    after: { host: string; method: string; path: string; count: number; bytes: number };
  }>;
}

export interface AppSettings {
  device_mode: DeviceMode;
  max_flows_in_memory: number;
  max_saved_sessions: number;
  default_show_values: boolean;
  enable_notifications: boolean;
  auto_analyze_live: boolean;
  pc_collab_enabled: boolean;
  pc_collab_port: number;
  pc_collab_token: string;
  language: string;
}

export interface CustomScript {
  name: string;
  size: number;
  content: string;
}
