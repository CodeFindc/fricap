import React, { useMemo, useState } from 'react';
import {
  Search,
  X,
  Copy,
  AlertTriangle,
  Layers,
  Code2,
  Binary,
  ShieldAlert,
} from 'lucide-react';
import { BodyView, FlowDetail, FlowSummary, PbField } from '../types';
import { apiRequest, ksuToast } from '../bridge/client';
import { formatBytes, methodBadge, severityColor, statusColor } from '../presets';

interface Props {
  sessionId: string | null;
  sessionLabel: string;
  flows: FlowSummary[];
  onJumpToCanary: (val: string) => void;
}

const FILTER_CHIPS = [
  { id: 'all', label: '全部' },
  { id: 'json', label: 'API/JSON' },
  { id: 'grpc', label: 'gRPC/PB' },
  { id: 'ws', label: 'WebSocket' },
  { id: 'err', label: '异常 >=400' },
  { id: 'findings', label: '含告警' },
  { id: 'sdk', label: 'SDK归因' },
];

export const FlowsPage: React.FC<Props> = ({ sessionId, sessionLabel, flows, onJumpToCanary }) => {
  const [chip, setChip] = useState('all');
  const [search, setSearch] = useState('');
  const [detail, setDetail] = useState<FlowDetail | null>(null);
  const [tab, setTab] = useState<'overview' | 'request' | 'response' | 'hex' | 'findings'>('overview');
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [visibleLimit, setVisibleLimit] = useState(60);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return flows.filter((f) => {
      if (chip === 'json' && !f.content_type.toLowerCase().includes('json')) return false;
      if (chip === 'grpc' && !f.protocol.toLowerCase().includes('grpc') && !f.content_type.includes('proto')) return false;
      if (chip === 'ws' && !f.protocol.toLowerCase().includes('web')) return false;
      if (chip === 'err' && f.status_code < 400) return false;
      if (chip === 'findings' && f.finding_count === 0) return false;
      if (chip === 'sdk' && !f.sdk) return false;
      if (q) {
        const hay = `${f.host} ${f.url} ${f.method} ${f.protocol} ${f.sdk || ''} ${f.status_code} ${f.dst_addr}`.toLowerCase();
        return hay.includes(q);
      }
      return true;
    });
  }, [flows, chip, search]);

  const visibleFlows = useMemo(() => filtered.slice(0, visibleLimit), [filtered, visibleLimit]);

  const handleSearchChange = (val: string) => {
    setSearch(val);
    setVisibleLimit(60);
  };

  const handleChipChange = (id: string) => {
    setChip(id);
    setVisibleLimit(60);
  };

  const openDetail = async (summary: FlowSummary) => {
    if (!sessionId) return;
    setLoadingDetail(true);
    try {
      const targetRef = summary.flow_ref || summary.flow_id;
      const res = await apiRequest<FlowDetail & { ok: boolean }>(
        'GET',
        `/api/sessions/${sessionId}/flows/${encodeURIComponent(targetRef)}`,
      );
      setDetail(res);
      setTab(res.response_body && res.response_body.kind !== 'empty' ? 'response' : 'overview');
    } catch (e) {
      ksuToast(`读取详情失败: ${e}`);
    } finally {
      setLoadingDetail(false);
    }
  };

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      ksuToast(`已复制${label}`);
    } catch {
      ksuToast(`复制失败，请手动长按复制`);
    }
  };

  return (
    <div className="space-y-3 pb-6">
      {/* Header / Search */}
      <div className="space-y-2">
        <div className="flex items-center justify-between text-xs text-slate-400">
          <span className="truncate">当前会话：{sessionLabel || '未选择'}</span>
          <span className="shrink-0">{filtered.length} / {flows.length} Flows</span>
        </div>
        <div className="relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => handleSearchChange(e.target.value)}
            placeholder="过滤域名、路径、方法、SDK 或状态码..."
            className="w-full bg-surface border border-border rounded-xl pl-9 pr-8 py-2 text-xs focus:outline-none focus:border-sky-500"
          />
          {search && (
            <button onClick={() => handleSearchChange('')} className="absolute right-2.5 top-2.5 text-slate-500">
              <X className="w-4 h-4" />
            </button>
          )}
        </div>
        <div className="flex gap-1.5 overflow-x-auto no-scrollbar pb-0.5">
          {FILTER_CHIPS.map((c) => (
            <button
              key={c.id}
              onClick={() => handleChipChange(c.id)}
              className={`px-3 py-1.5 rounded-full text-[11px] font-medium shrink-0 border transition ${
                chip === c.id
                  ? 'bg-sky-500 text-slate-950 border-sky-400'
                  : 'bg-surface border-border text-slate-300'
              }`}
            >
              {c.label}
            </button>
          ))}
        </div>
      </div>

      {/* Flow List (windowed pagination to keep Android WebView at 60fps) */}
      <div className="space-y-2">
        {visibleFlows.map((f) => {
          let pathDisplay = f.url;
          try {
            const u = new URL(f.url);
            pathDisplay = u.pathname + u.search;
          } catch {
            /* keep raw */
          }
          return (
            <button
              key={f.flow_id}
              onClick={() => openDetail(f)}
              className="card w-full p-3 text-left active:scale-[0.99] transition hover:border-sky-500/40 space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 min-w-0">
                  {f.method && (
                    <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded border shrink-0 ${methodBadge(f.method)}`}>
                      {f.method}
                    </span>
                  )}
                  <span className="text-[10px] px-1.5 py-0.5 rounded bg-elevated text-slate-300 border border-border shrink-0">
                    {f.protocol}
                  </span>
                  {f.status_code > 0 && (
                    <span className={`text-[11px] font-mono font-bold ${statusColor(f.status_code)}`}>
                      {f.status_code}
                    </span>
                  )}
                  {f.sdk && (
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-violet-500/20 text-violet-300 border border-violet-500/30 truncate">
                      {f.sdk}
                    </span>
                  )}
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  {f.finding_count > 0 && (
                    <span className={`text-[10px] px-1.5 py-0.5 rounded-full border flex items-center gap-0.5 ${severityColor(f.max_severity)}`}>
                      <AlertTriangle className="w-2.5 h-2.5" /> {f.finding_count}
                    </span>
                  )}
                  <span className="text-[10px] text-slate-500 font-mono">{formatBytes(f.total_bytes)}</span>
                </div>
              </div>
              <div className="text-xs font-medium text-slate-100 truncate">{f.host}</div>
              <div className="text-[11px] text-slate-400 font-mono truncate">{pathDisplay || `${f.dst_addr}:${f.dst_port}`}</div>
              <div className="flex items-center justify-between text-[10px] text-slate-500">
                <span>
                  {f.flow_ref && <span className="mr-2 font-mono">{f.flow_ref}</span>}
                  {f.phase && <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 mr-2">{f.phase}</span>}
                  {f.transport_kind && <span>{f.transport_kind}</span>}
                </span>
                <span>{f.duration > 0 ? `${Math.round(f.duration * 1000)} ms` : ''}</span>
              </div>
            </button>
          );
        })}

        {filtered.length > visibleLimit && (
          <button
            onClick={() => setVisibleLimit((n) => n + 80)}
            className="btn-ghost w-full py-2.5 text-xs text-sky-300"
          >
            加载更多（已显示 {visibleLimit} / {filtered.length} 条）
          </button>
        )}

        {filtered.length === 0 && (
          <div className="card p-8 text-center text-xs text-slate-400">
            {flows.length === 0 ? '暂无流量记录。可在“抓包台”开始抓包，或在“会话”中打开历史 .tap。' : '当前筛选条件无匹配流量。'}
          </div>
        )}
      </div>

      {/* Loading overlay */}
      {loadingDetail && (
        <div className="fixed inset-0 z-40 bg-black/40 flex items-center justify-center text-xs text-slate-200">
          正在解码报文详情...
        </div>
      )}

      {/* Fullscreen Bottom Sheet Detail Drawer */}
      {detail && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex flex-col justify-end">
          <div className="bg-surface border-t border-border rounded-t-3xl max-h-[90vh] flex flex-col safe-bottom">
            <div className="p-4 border-b border-border flex items-center justify-between gap-3">
              <div className="min-w-0">
                <div className="text-sm font-semibold truncate">
                  {detail.flow.request?.method || detail.flow.detected_protocol}{' '}
                  <span className="text-sky-300 font-mono text-xs">{detail.flow.request?.host || detail.flow.dst_addr}</span>
                </div>
                <div className="text-[11px] text-slate-400 font-mono truncate">
                  {detail.flow.request?.url || `${detail.flow.src_addr}:${detail.flow.src_port} → ${detail.flow.dst_addr}:${detail.flow.dst_port}`}
                </div>
              </div>
              <button onClick={() => setDetail(null)} className="p-2 rounded-xl bg-elevated text-slate-300 shrink-0">
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Quick actions */}
            <div className="px-4 py-2 border-b border-border flex gap-2 overflow-x-auto no-scrollbar">
              {detail.curl && (
                <button onClick={() => copyText(detail.curl, ' cURL 命令')} className="btn-ghost px-3 py-1.5 text-[11px] flex items-center gap-1 shrink-0">
                  <Copy className="w-3 h-3 text-sky-400" /> 复制 cURL
                </button>
              )}
              {detail.response_body?.text && (
                <button onClick={() => copyText(detail.response_body!.text!, '响应体')} className="btn-ghost px-3 py-1.5 text-[11px] flex items-center gap-1 shrink-0">
                  <Code2 className="w-3 h-3 text-emerald-400" /> 复制响应
                </button>
              )}
              {detail.flow.request?.host && (
                <button
                  onClick={() => {
                    onJumpToCanary(detail.flow.request!.host);
                    setDetail(null);
                  }}
                  className="btn-ghost px-3 py-1.5 text-[11px] flex items-center gap-1 shrink-0"
                >
                  <Search className="w-3 h-3 text-amber-400" /> 金丝雀追踪
                </button>
              )}
            </div>

            {/* Tabs */}
            <div className="px-4 pt-2 flex gap-1 border-b border-border overflow-x-auto no-scrollbar">
              {[
                { id: 'overview', label: '概览归因', icon: Layers },
                { id: 'request', label: '请求', icon: Code2 },
                { id: 'response', label: '响应', icon: Code2 },
                { id: 'hex', label: 'Hex', icon: Binary },
                { id: 'findings', label: `告警(${detail.findings.length})`, icon: ShieldAlert },
              ].map((t) => (
                <button
                  key={t.id}
                  onClick={() => setTab(t.id as typeof tab)}
                  className={`px-3 py-2 text-xs font-medium border-b-2 transition shrink-0 ${
                    tab === t.id
                      ? 'border-sky-400 text-sky-300'
                      : 'border-transparent text-slate-400'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            {/* Tab Content */}
            <div className="p-4 overflow-y-auto space-y-3 text-xs flex-1">
              {tab === 'overview' && (
                <div className="space-y-3">
                  <KvCard
                    title="连接元数据"
                    rows={[
                      ['协议', detail.flow.detected_protocol || detail.flow.transport],
                      ['源地址', `${detail.flow.src_addr}:${detail.flow.src_port}`],
                      ['目标地址', `${detail.flow.dst_addr}:${detail.flow.dst_port}`],
                      ['TLS 库', detail.flow.tls?.library || '-'],
                      ['SNI / ALPN', `${detail.flow.tls?.sni || '-'} / ${detail.flow.tls?.alpn || '-'}`],
                      ['阶段标签', detail.flow.phase || '-'],
                    ]}
                  />
                  {detail.flow.attribution && (
                    <KvCard
                      title="Transport vs SDK 归因"
                      rows={[
                        ['传输层', `${detail.flow.attribution.transport?.kind || '-'} (${detail.flow.attribution.transport?.module || '-'})`],
                        ['发起 SDK', detail.flow.attribution.originator?.sdk || '未匹配'],
                        ['厂商/分类', detail.flow.attribution.originator ? `${detail.flow.attribution.originator.vendor} / ${detail.flow.attribution.originator.category}` : '-'],
                        ['置信度/来源', `${detail.flow.attribution.confidence || '-'} (${detail.flow.attribution.source || '-'})`],
                      ]}
                    />
                  )}
                  {detail.flow.caller_stack && (
                    <div className="bg-canvas rounded-xl border border-border p-3 space-y-1.5">
                      <div className="font-semibold text-sky-300">调用栈 ({detail.flow.caller_stack.thread_name || 'thread'})</div>
                      {detail.flow.caller_stack.java_frames.map((fr, i) => (
                        <div key={i} className="font-mono text-[10px] text-slate-300 break-all">{fr}</div>
                      ))}
                      {detail.flow.caller_stack.native_frames.map((fr, i) => (
                        <div key={i} className="font-mono text-[10px] text-slate-400 break-all">{fr.module} :: {fr.symbol}</div>
                      ))}
                    </div>
                  )}
                  {detail.flow.ws_frames && detail.flow.ws_frames.length > 0 && (
                    <div className="bg-canvas rounded-xl border border-border p-3 space-y-1.5">
                      <div className="font-semibold text-emerald-300">WebSocket 帧 ({detail.flow.ws_frames.length})</div>
                      {detail.flow.ws_frames.map((w, i) => (
                        <div key={i} className="text-[11px] font-mono bg-elevated rounded-lg p-2 break-all">
                          <span className={w.direction === 'write' ? 'text-sky-300' : 'text-emerald-300'}>
                            {w.direction === 'write' ? '↑' : '↓'} [{w.opcode}] {w.payload_len}B
                          </span>
                          <div className="text-slate-300 mt-0.5">{w.preview}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {tab === 'request' && (
                <div className="space-y-3">
                  <HeadersBlock headers={detail.flow.request?.headers} />
                  <BodyRenderer body={detail.request_body} />
                </div>
              )}

              {tab === 'response' && (
                <div className="space-y-3">
                  <HeadersBlock headers={detail.flow.response?.headers} />
                  <BodyRenderer body={detail.response_body} />
                </div>
              )}

              {tab === 'hex' && (
                <pre className="bg-canvas border border-border rounded-xl p-3 text-[10px] overflow-x-auto text-slate-300 leading-relaxed">
                  {detail.raw_hexdump || '无原始块数据'}
                </pre>
              )}

              {tab === 'findings' && (
                <div className="space-y-2">
                  {detail.findings.map((f, i) => (
                    <div key={i} className="bg-canvas border border-border rounded-xl p-3 space-y-1">
                      <div className="flex items-center gap-2">
                        <span className={`text-[10px] px-2 py-0.5 rounded-full border uppercase ${severityColor(f.severity)}`}>
                          {f.severity}
                        </span>
                        <span className="font-semibold text-slate-100">{f.title}</span>
                      </div>
                      <div className="text-[11px] text-slate-400">{f.description}</div>
                    </div>
                  ))}
                  {detail.findings.length === 0 && (
                    <div className="text-slate-500 text-center py-6">此报文未触发安全/隐私告警</div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

const KvCard: React.FC<{ title: string; rows: Array<[string, string]> }> = ({ title, rows }) => (
  <div className="bg-canvas rounded-xl border border-border p-3 space-y-1.5">
    <div className="font-semibold text-sky-300 mb-1">{title}</div>
    {rows.map(([k, v]) => (
      <div key={k} className="flex justify-between gap-3 text-[11px]">
        <span className="text-slate-500 shrink-0">{k}</span>
        <span className="text-slate-200 font-mono text-right break-all">{v}</span>
      </div>
    ))}
  </div>
);

const HeadersBlock: React.FC<{ headers?: Record<string, string> }> = ({ headers }) => {
  const entries = headers ? Object.entries(headers) : [];
  if (entries.length === 0) return <div className="text-slate-500">无头部字段</div>;
  return (
    <div className="bg-canvas border border-border rounded-xl p-3 space-y-1">
      <div className="text-[11px] font-semibold text-slate-300 mb-1">Headers ({entries.length})</div>
      {entries.map(([k, v]) => (
        <div key={k} className="font-mono text-[10px] break-all">
          <span className="text-sky-300">{k}:</span> <span className="text-slate-300">{v}</span>
        </div>
      ))}
    </div>
  );
};

const BodyRenderer: React.FC<{ body?: BodyView | null }> = ({ body }) => {
  if (!body || body.kind === 'empty') {
    return <div className="text-slate-500 text-center py-4">无 Body 内容</div>;
  }
  if (body.kind === 'image' && body.data_url) {
    return <img src={body.data_url} alt="" className="max-w-full rounded-xl border border-border" />;
  }
  if (body.kind === 'json' && body.json !== undefined) {
    return (
      <pre className="bg-canvas border border-border rounded-xl p-3 text-[11px] overflow-x-auto text-emerald-300 leading-relaxed">
        {JSON.stringify(body.json, null, 2)}
      </pre>
    );
  }
  if (body.kind === 'grpc' && body.grpc_frames) {
    return (
      <div className="space-y-2">
        {body.grpc_frames.map((fr, i) => (
          <div key={i} className="bg-canvas border border-border rounded-xl p-3 space-y-1.5">
            <div className="text-[11px] font-semibold text-violet-300">
              gRPC Frame #{i + 1} · {fr.length} B {fr.compressed ? '(compressed)' : ''}
            </div>
            <PbTree fields={fr.fields} />
          </div>
        ))}
      </div>
    );
  }
  if (body.kind === 'protobuf' && body.pb_fields) {
    return (
      <div className="bg-canvas border border-border rounded-xl p-3 space-y-1.5">
        <div className="text-[11px] font-semibold text-violet-300">Protobuf Wire Tree ({body.size} B)</div>
        <PbTree fields={body.pb_fields} />
      </div>
    );
  }
  return (
    <pre className="bg-canvas border border-border rounded-xl p-3 text-[11px] overflow-x-auto text-slate-300 whitespace-pre-wrap break-all">
      {body.text || body.hexdump}
    </pre>
  );
};

const PbTree: React.FC<{ fields: PbField[]; depth?: number }> = ({ fields, depth = 0 }) => (
  <div className={`space-y-1 ${depth > 0 ? 'pl-3 border-l border-border' : ''}`}>
    {fields.map((f, idx) => (
      <div key={idx} className="font-mono text-[10px]">
        <span className="text-sky-300">#{f.field_number}</span>{' '}
        <span className="text-slate-500">(wt:{f.wire_type})</span>:{' '}
        {f.value.kind === 'message' ? (
          <PbTree fields={f.value.value as PbField[]} depth={depth + 1} />
        ) : (
          <span className="text-emerald-300 break-all">{String(f.value.value)}</span>
        )}
      </div>
    ))}
  </div>
);
