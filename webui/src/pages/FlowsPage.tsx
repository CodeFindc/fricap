import React, { useEffect, useMemo, useState } from 'react';
import {
  Search,
  X,
  Copy,
  AlertTriangle,
  Layers,
  Code2,
  Binary,
  ShieldAlert,
  Play,
  Plus,
  Trash2,
  RotateCcw,
  Download,
  Loader2,
  CheckCircle2,
  Send,
} from 'lucide-react';
import { BodyView, ExportResult, FlowDetail, FlowSummary, PbField, ReplayResult } from '../types';
import { apiRequest, isKernelSU, ksuToast } from '../bridge/client';
import { formatBytes, methodBadge, severityColor, statusColor } from '../presets';

interface Props {
  sessionId: string | null;
  sessionLabel: string;
  flows: FlowSummary[];
  jumpFlowRef?: { ref: string; nonce: number } | null;
  onJumpToCanary: (val: string) => void;
  onGoToCapture?: () => void;
}

interface HeaderRow {
  id: number;
  key: string;
  value: string;
  enabled: boolean;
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

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];

const SKIPPED_REPLAY_HEADERS = new Set([
  'content-length',
  'transfer-encoding',
  'accept-encoding',
  'host',
  'connection',
  'keep-alive',
]);

let headerRowCounter = 1;

function buildHeaderRowsFromFlow(headers?: Record<string, string>): HeaderRow[] {
  if (!headers) return [];
  const rows: HeaderRow[] = [];
  for (const [k, v] of Object.entries(headers)) {
    const low = k.trim().toLowerCase();
    if (!low || low.startsWith(':') || SKIPPED_REPLAY_HEADERS.has(low)) continue;
    rows.push({ id: ++headerRowCounter, key: k, value: v, enabled: true });
  }
  return rows;
}

export const FlowsPage: React.FC<Props> = ({
  sessionId,
  sessionLabel,
  flows,
  jumpFlowRef,
  onJumpToCanary,
  onGoToCapture,
}) => {
  const [chip, setChip] = useState('all');
  const [search, setSearch] = useState('');
  const [detail, setDetail] = useState<FlowDetail | null>(null);
  const [detailRef, setDetailRef] = useState<string>('');
  const [tab, setTab] = useState<'overview' | 'request' | 'response' | 'replay' | 'hex' | 'findings'>('overview');
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [visibleLimit, setVisibleLimit] = useState(60);

  // Full export state
  const [exporting, setExporting] = useState(false);
  const [exportBanner, setExportBanner] = useState<ExportResult | null>(null);

  // Replay composer state
  const [replayMethod, setReplayMethod] = useState('GET');
  const [replayUrl, setReplayUrl] = useState('');
  const [replayHeaders, setReplayHeaders] = useState<HeaderRow[]>([]);
  const [replayBody, setReplayBody] = useState('');
  const [replayBodyEncoding, setReplayBodyEncoding] = useState<'text' | 'base64'>('text');
  const [replayInsecureTls, setReplayInsecureTls] = useState(false);
  const [replayFollowRedirects, setReplayFollowRedirects] = useState(true);
  const [replayHttp2, setReplayHttp2] = useState(false);
  const [replayTimeoutSecs, setReplayTimeoutSecs] = useState(15);
  const [replayProxy, setReplayProxy] = useState('');
  const [replaySending, setReplaySending] = useState(false);
  const [replayError, setReplayError] = useState<string | null>(null);
  const [replayHistory, setReplayHistory] = useState<ReplayResult[]>([]);
  const [activeReplayIdx, setActiveReplayIdx] = useState(0);

  const seedReplayFromDetail = (d: FlowDetail) => {
    const req = d.flow.request;
    setReplayMethod((req?.method || 'GET').toUpperCase());
    setReplayUrl(req?.url || '');
    setReplayHeaders(buildHeaderRowsFromFlow(req?.headers));
    if (d.request_body_is_binary && d.request_body_base64) {
      setReplayBody(d.request_body_base64);
      setReplayBodyEncoding('base64');
    } else if (d.request_body?.text !== undefined) {
      setReplayBody(d.request_body.text);
      setReplayBodyEncoding('text');
    } else {
      setReplayBody('');
      setReplayBodyEncoding('text');
    }
    setReplayHttp2(Boolean(req?.protocol?.includes('2')));
    setReplayError(null);
    setReplayHistory([]);
    setActiveReplayIdx(0);
  };

  const [order, setOrder] = useState('latest');
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const matches = flows.filter((f) => {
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
    return matches.sort((a,b) =>
      (order === 'bytes' ? b.total_bytes - a.total_bytes :
       order === 'duration' ? b.duration - a.duration : 0) || b.started - a.started);
  }, [flows, chip, search, order]);

  const trend = useMemo(() => {
    const bins = Array<number>(24).fill(0);
    if (!filtered.length) return null;
    const times = filtered.map(f => f.started);
    const start = Math.min(...times);
    const span = Math.max(...times) - start;
    for (const t of times) bins[span ? Math.min(23, Math.floor((t-start)*24/span)) : 0]++;
    return { bins, peak: Math.max(...bins), bytes: filtered.reduce((n,f) => n + f.total_bytes, 0) };
  }, [filtered]);

  const visibleFlows = useMemo(() => filtered.slice(0, visibleLimit), [filtered, visibleLimit]);

  const handleSearchChange = (val: string) => {
    setSearch(val);
    setVisibleLimit(60);
  };

  const handleChipChange = (id: string) => {
    setChip(id);
    setVisibleLimit(60);
  };

  const openDetailByRef = async (targetRef: string, initialTab?: 'replay') => {
    if (!sessionId || !targetRef) return;
    setLoadingDetail(true);
    try {
      const res = await apiRequest<FlowDetail & { ok: boolean }>(
        'GET',
        `/api/sessions/${sessionId}/flows/${encodeURIComponent(targetRef)}`,
      );
      setDetail(res);
      setDetailRef(targetRef);
      seedReplayFromDetail(res);
      if (initialTab === 'replay') {
        setTab('replay');
      } else {
        setTab(res.response_body && res.response_body.kind !== 'empty' ? 'response' : 'overview');
      }
    } catch (e) {
      ksuToast(`读取详情失败: ${e}`);
    } finally {
      setLoadingDetail(false);
    }
  };

  const openDetail = async (summary: FlowSummary, initialTab?: 'replay') => {
    await openDetailByRef(summary.flow_id, initialTab);
  };

  useEffect(() => {
    // Close stale detail drawer and export banner whenever the active session switches
    setDetail(null);
    setDetailRef('');
    setExportBanner(null);
  }, [sessionId]);

  useEffect(() => {
    if (jumpFlowRef?.ref && sessionId) {
      void openDetailByRef(jumpFlowRef.ref);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [jumpFlowRef?.nonce, sessionId]);

  const handleExportSessionAll = async () => {
    if (!sessionId) {
      ksuToast('当前没有选中的抓包会话');
      return;
    }
    setExporting(true);
    try {
      if (isKernelSU()) {
        const res = await apiRequest<ExportResult>('POST', `/api/sessions/${sessionId}/export`, {
          format: 'all',
          include_bodies: true,
        });
        setExportBanner(res);
        ksuToast(`已导出全部内容（${res.file_count} 个文件）至 ${res.path}`);
      } else {
        window.open(`/api/sessions/${sessionId}/download/all`, '_blank');
        ksuToast('开始下载完整 ZIP 抓包归档');
      }
    } catch (e) {
      ksuToast(`导出失败: ${e}`);
    } finally {
      setExporting(false);
    }
  };

  const handleExportCurrentFlow = async () => {
    if (!sessionId || !detailRef) return;
    try {
      if (isKernelSU()) {
        const res = await apiRequest<ExportResult>(
          'POST',
          `/api/sessions/${sessionId}/flows/${encodeURIComponent(detailRef)}/export`,
          {},
        );
        ksuToast(`已导出本条报文至 ${res.path}`);
      } else {
        const blob = new Blob([JSON.stringify(detail, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `flow-${detailRef}.json`;
        a.click();
        URL.revokeObjectURL(url);
      }
    } catch (e) {
      ksuToast(`导出失败: ${e}`);
    }
  };

  const handleSendReplay = async () => {
    if (!replayUrl.trim()) {
      setReplayError('请填写完整的 http:// 或 https:// 请求地址');
      return;
    }
    setReplaySending(true);
    setReplayError(null);
    try {
      const headersObj: Record<string, string> = {};
      for (const h of replayHeaders) {
        if (h.enabled && h.key.trim()) {
          headersObj[h.key.trim()] = h.value;
        }
      }
      const res = await apiRequest<{ ok: boolean; replay: ReplayResult }>('POST', '/api/replay', {
        method: replayMethod,
        url: replayUrl.trim(),
        headers: headersObj,
        body: replayBody,
        body_encoding: replayBodyEncoding,
        insecure_tls: replayInsecureTls,
        follow_redirects: replayFollowRedirects,
        timeout_secs: replayTimeoutSecs,
        proxy: replayProxy.trim() || null,
        http2: replayHttp2,
      });
      setReplayHistory((prev) => {
        const next = [res.replay, ...prev.slice(0, 9)];
        return next;
      });
      setActiveReplayIdx(0);
      ksuToast(`重放完成：HTTP ${res.replay.status_code} (${Math.round(res.replay.duration_ms)} ms)`);
    } catch (e) {
      const msg = String(e);
      setReplayError(msg);
      ksuToast(`重放失败: ${msg}`);
    } finally {
      setReplaySending(false);
    }
  };

  const formatReplayBodyJson = () => {
    if (replayBodyEncoding !== 'text' || !replayBody.trim()) return;
    try {
      const parsed = JSON.parse(replayBody);
      setReplayBody(JSON.stringify(parsed, null, 2));
      ksuToast('JSON 已格式化');
    } catch {
      ksuToast('当前 Body 不是有效的 JSON');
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

  const activeReplay = replayHistory[activeReplayIdx] || null;

  return (
    <div className="space-y-3 pb-6">
      {/* Header / Search */}
      <div className="space-y-2">
        <div className="flex items-center justify-between gap-2 text-xs text-slate-400">
          <span className="truncate text-sm text-slate-100 font-semibold" title={sessionLabel}>{sessionLabel || '未选择会话'}</span>
          <div className="flex items-center gap-2 shrink-0">
            <span>{filtered.length} / {flows.length} 条</span>
            {sessionId && flows.length > 0 && (
              <button
                onClick={handleExportSessionAll}
                disabled={exporting}
                className="px-2.5 py-1 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 border border-emerald-500/40 text-emerald-300 text-[11px] font-medium flex items-center gap-1"
              >
                {exporting ? (
                  <Loader2 className="w-3 h-3 animate-spin" />
                ) : (
                  <Download className="w-3 h-3" />
                )}
                导出全部
              </button>
            )}
          </div>
        </div>

        {exportBanner && (
          <div className="rounded-xl bg-emerald-950/40 border border-emerald-500/40 p-2.5 text-[11px] text-emerald-200 flex items-start justify-between gap-2">
            <div className="min-w-0 space-y-0.5">
              <div className="font-semibold flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                已导出全部抓包内容（{exportBanner.file_count} 个文件 · {formatBytes(exportBanner.size_bytes)}）
              </div>
              <div className="font-mono text-[10px] text-emerald-300/90 break-all">
                {exportBanner.path}
              </div>
            </div>
            <button
              onClick={() => setExportBanner(null)}
              className="text-emerald-300 hover:text-white p-0.5 shrink-0"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}

        <div className="relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            aria-label="搜索流量"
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

      {flows.length > 0 && <div className="card px-3 py-2 flex flex-wrap gap-3 items-center text-xs">
        {trend && <>
          <div className="min-w-0">
            <div className="font-semibold tabular-nums">{formatBytes(trend.bytes)}</div>
            <div className="text-slate-400 mt-1">匹配流量</div>
          </div>
          <figure className="flex-1 min-w-[92px]">
            <div className="flex gap-px items-end h-6" aria-hidden="true">
              {trend.bins.map((n,i) => <span key={i} title={n+' 条'} style={{height: n ? Math.max(10,n*100/trend.peak)+'%' : '1px'}}
                className="bg-sky-400 flex-1 rounded-t-sm" />)}
            </div>
            <figcaption className="text-slate-400 mt-1">起始时间分布 · 峰值 {trend.peak} 条</figcaption>
          </figure>
        </>}
        <select aria-label="流量排序" className="input-field p-2 ml-auto" value={order} onChange={e => setOrder(e.target.value)}>
          <option value="latest">最新优先</option><option value="duration">耗时最长</option><option value="bytes">流量最大</option>
        </select>
      </div>}
      <div className="flow-list space-y-2">
        {visibleFlows.map((f) => {
          let pathDisplay = f.url;
          try {
            const u = new URL(f.url);
            pathDisplay = u.pathname + u.search;
          } catch {
            /* keep raw */
          }
          const isHttpLike = Boolean(f.method && f.url && /^https?:\/\//i.test(f.url));
          return (
            <div
              key={f.flow_id}
              className="card flow-row w-full p-3 hover:border-sky-500/40 space-y-1.5 transition"
            >
              <button
                onClick={() => openDetail(f)}
                className="w-full text-left active:scale-[0.99] transition space-y-1.5"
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
                <div title={f.host} className="text-sm font-medium text-slate-100 truncate">{f.host}</div>
                <div className="text-[11px] text-slate-400 font-mono truncate">{pathDisplay || `${f.dst_addr}:${f.dst_port}`}</div>
              </button>
              <div className="flex items-center justify-between text-[10px] text-slate-500 pt-0.5">
                <span className="truncate">
                  {f.flow_ref && <span className="mr-2 font-mono">{f.flow_ref}</span>}
                  {f.phase && <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 mr-2">{f.phase}</span>}
                  {f.transport_kind && <span>{f.transport_kind}</span>}
                </span>
                <div className="flex items-center gap-2 shrink-0">
                  <span>{f.duration > 0 ? `${Math.round(f.duration * 1000)} ms` : ''}</span>
                  {isHttpLike && (
                    <button
                      onClick={() => openDetail(f, 'replay')}
                      className="px-2 py-0.5 rounded-md bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/30 text-sky-300 text-[10px] font-medium flex items-center gap-1"
                    >
                      <Play className="w-2.5 h-2.5 fill-current" /> 重放
                    </button>
                  )}
                </div>
              </div>
            </div>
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
          <div className="card p-8 text-center space-y-3 text-xs text-slate-400">
            <div>
              {flows.length === 0
                ? '暂无流量记录。可在“抓包台”开始抓包，或在“会话”中打开历史记录。'
                : '当前筛选条件无匹配流量。'}
            </div>
            {flows.length > 0 && <button className="btn-ghost px-4" onClick={() => { handleSearchChange(''); handleChipChange('all'); }}>清除筛选</button>}
            {flows.length === 0 && onGoToCapture && (
              <button onClick={onGoToCapture} className="btn-primary px-4 py-2 text-xs">
                前往抓包台
              </button>
            )}
          </div>
        )}
      </div>

      {/* Loading overlay */}
      {loadingDetail && (
        <div className="fixed inset-0 z-40 bg-black/50 backdrop-blur-sm flex items-center justify-center text-xs text-slate-200">
          <div className="card px-4 py-2.5 flex items-center gap-2">
            <Loader2 className="w-3.5 h-3.5 animate-spin text-sky-400" />
            正在解码报文详情...
          </div>
        </div>
      )}

      {/* Fullscreen Bottom Sheet Detail Drawer */}
      {detail && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex flex-col justify-end">
          <div className="bg-surface border-t border-white/[0.1] rounded-t-3xl max-h-[92vh] flex flex-col safe-bottom animate-sheet-up shadow-2xl">
            <div className="flex justify-center pt-2 pb-0.5">
              <span className="w-10 h-1 rounded-full bg-white/15" />
            </div>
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
              {detail.flow.request?.url && (
                <button
                  onClick={() => setTab('replay')}
                  className="px-3 py-1.5 rounded-xl bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 text-[11px] font-semibold flex items-center gap-1 shrink-0"
                >
                  <Play className="w-3 h-3 fill-current" /> 编辑 / 重放
                </button>
              )}
              <button
                onClick={handleExportCurrentFlow}
                className="btn-ghost px-3 py-1.5 text-[11px] flex items-center gap-1 shrink-0"
              >
                <Download className="w-3 h-3 text-sky-400" /> 导出本条 JSON
              </button>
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
                { id: 'replay', label: `重放${replayHistory.length ? `(${replayHistory.length})` : ''}`, icon: Play },
                { id: 'hex', label: 'Hex', icon: Binary },
                { id: 'findings', label: `告警(${detail.findings.length})`, icon: ShieldAlert },
              ].map((t) => (
                <button
                  key={t.id}
                  onClick={() => setTab(t.id as typeof tab)}
                  className={`px-3 py-2 text-xs font-medium border-b-2 transition shrink-0 ${
                    tab === t.id
                      ? t.id === 'replay'
                        ? 'border-emerald-400 text-emerald-300'
                        : 'border-sky-400 text-sky-300'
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

              {tab === 'replay' && (
                <div className="space-y-3">
                  {/* Method + URL */}
                  <div className="flex gap-2">
                    <select
                      value={replayMethod}
                      onChange={(e) => setReplayMethod(e.target.value)}
                      className="bg-canvas border border-border rounded-xl px-2.5 py-2 text-xs font-bold text-sky-300 shrink-0"
                    >
                      {HTTP_METHODS.map((m) => (
                        <option key={m} value={m}>
                          {m}
                        </option>
                      ))}
                    </select>
                    <input
                      value={replayUrl}
                      onChange={(e) => setReplayUrl(e.target.value)}
                      placeholder="https://api.example.com/..."
                      className="flex-1 bg-canvas border border-border rounded-xl px-3 py-2 text-xs font-mono focus:outline-none focus:border-emerald-500"
                    />
                  </div>

                  {/* Editable Headers */}
                  <div className="bg-canvas border border-border rounded-xl p-3 space-y-2">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-300">请求头 Headers ({replayHeaders.filter((h) => h.enabled).length})</span>
                      <button
                        onClick={() =>
                          setReplayHeaders((prev) => [
                            ...prev,
                            { id: ++headerRowCounter, key: '', value: '', enabled: true },
                          ])
                        }
                        className="text-[11px] text-sky-300 hover:text-sky-200 flex items-center gap-0.5"
                      >
                        <Plus className="w-3.5 h-3.5" /> 添加
                      </button>
                    </div>
                    <div className="space-y-1.5 max-h-48 overflow-y-auto pr-0.5">
                      {replayHeaders.map((h) => (
                        <div key={h.id} className="flex items-center gap-1.5">
                          <input
                            type="checkbox"
                            checked={h.enabled}
                            onChange={(e) =>
                              setReplayHeaders((prev) =>
                                prev.map((r) => (r.id === h.id ? { ...r, enabled: e.target.checked } : r)),
                              )
                            }
                            className="accent-emerald-500 shrink-0"
                          />
                          <input
                            value={h.key}
                            onChange={(e) =>
                              setReplayHeaders((prev) =>
                                prev.map((r) => (r.id === h.id ? { ...r, key: e.target.value } : r)),
                              )
                            }
                            placeholder="Header-Name"
                            className="w-28 sm:w-36 bg-elevated border border-border rounded-lg px-2 py-1 text-[10px] font-mono text-sky-300"
                          />
                          <input
                            value={h.value}
                            onChange={(e) =>
                              setReplayHeaders((prev) =>
                                prev.map((r) => (r.id === h.id ? { ...r, value: e.target.value } : r)),
                              )
                            }
                            placeholder="Value"
                            className="flex-1 bg-elevated border border-border rounded-lg px-2 py-1 text-[10px] font-mono text-slate-200 min-w-0"
                          />
                          <button
                            onClick={() => setReplayHeaders((prev) => prev.filter((r) => r.id !== h.id))}
                            className="p-1 text-slate-500 hover:text-rose-400 shrink-0"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      ))}
                      {replayHeaders.length === 0 && (
                        <div className="text-[11px] text-slate-500 text-center py-1">无自定义请求头，可点击右上角添加</div>
                      )}
                    </div>
                  </div>

                  {/* Editable Request Body */}
                  <div className="bg-canvas border border-border rounded-xl p-3 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-300">请求体 Body</span>
                      <div className="flex items-center gap-1.5">
                        {replayBodyEncoding === 'text' && (
                          <button
                            onClick={formatReplayBodyJson}
                            className="text-[10px] px-2 py-0.5 rounded bg-elevated border border-border text-sky-300"
                          >
                            格式化 JSON
                          </button>
                        )}
                        <button
                          onClick={() =>
                            setReplayBodyEncoding((enc) => (enc === 'text' ? 'base64' : 'text'))
                          }
                          className="text-[10px] px-2 py-0.5 rounded bg-elevated border border-border text-slate-300 font-mono"
                        >
                          {replayBodyEncoding === 'base64' ? 'Base64 模式' : 'Text 模式'}
                        </button>
                      </div>
                    </div>
                    <textarea
                      value={replayBody}
                      onChange={(e) => setReplayBody(e.target.value)}
                      rows={5}
                      placeholder={
                        replayBodyEncoding === 'base64'
                          ? 'Base64 编码的二进制请求体...'
                          : '请求体内容（JSON / 表单 / 纯文本，GET 请求可留空）...'
                      }
                      className="w-full bg-elevated border border-border rounded-xl p-2.5 text-[11px] font-mono text-slate-200 focus:outline-none focus:border-emerald-500"
                    />
                  </div>

                  {/* Options */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px]">
                    <label className="flex items-center gap-1.5 bg-canvas border border-border rounded-xl px-2.5 py-2">
                      <input
                        type="checkbox"
                        checked={replayFollowRedirects}
                        onChange={(e) => setReplayFollowRedirects(e.target.checked)}
                        className="accent-emerald-500"
                      />
                      <span>跟随重定向</span>
                    </label>
                    <label className="flex items-center gap-1.5 bg-canvas border border-border rounded-xl px-2.5 py-2">
                      <input
                        type="checkbox"
                        checked={replayInsecureTls}
                        onChange={(e) => setReplayInsecureTls(e.target.checked)}
                        className="accent-amber-500"
                      />
                      <span>忽略证书 (-k)</span>
                    </label>
                    <label className="flex items-center gap-1.5 bg-canvas border border-border rounded-xl px-2.5 py-2">
                      <input
                        type="checkbox"
                        checked={replayHttp2}
                        onChange={(e) => setReplayHttp2(e.target.checked)}
                        className="accent-sky-500"
                      />
                      <span>启用 HTTP/2</span>
                    </label>
                    <div className="flex items-center gap-1.5 bg-canvas border border-border rounded-xl px-2.5 py-1.5">
                      <span className="text-slate-400 shrink-0">超时</span>
                      <input
                        type="number"
                        min={1}
                        max={60}
                        value={replayTimeoutSecs}
                        onChange={(e) => setReplayTimeoutSecs(Math.max(1, Math.min(60, Number(e.target.value) || 15)))}
                        className="w-full bg-transparent text-right font-mono text-slate-200 focus:outline-none"
                      />
                      <span className="text-slate-500">s</span>
                    </div>
                  </div>

                  <input
                    value={replayProxy}
                    onChange={(e) => setReplayProxy(e.target.value)}
                    placeholder="可选上游代理（如 http://127.0.0.1:8888 或 socks5://127.0.0.1:1080，留空直连）"
                    className="w-full bg-canvas border border-border rounded-xl px-3 py-2 text-[11px] font-mono text-slate-300 focus:outline-none focus:border-sky-500"
                  />

                  {/* Replay Action Bar */}
                  <div className="flex gap-2">
                    <button
                      onClick={handleSendReplay}
                      disabled={replaySending}
                      className="flex-1 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs flex items-center justify-center gap-1.5 shadow-lg shadow-emerald-500/20 disabled:opacity-60"
                    >
                      {replaySending ? (
                        <Loader2 className="w-4 h-4 animate-spin" />
                      ) : (
                        <Send className="w-3.5 h-3.5" />
                      )}
                      {replaySending ? '正在发送重放请求...' : '发送重放请求'}
                    </button>
                    <button
                      onClick={() => seedReplayFromDetail(detail)}
                      title="恢复为抓包原始请求"
                      className="btn-ghost px-3 py-2.5 text-xs flex items-center gap-1 shrink-0"
                    >
                      <RotateCcw className="w-3.5 h-3.5" /> 重置
                    </button>
                  </div>

                  {replayError && (
                    <div className="rounded-xl bg-rose-950/40 border border-rose-500/40 p-3 text-[11px] text-rose-200 break-all">
                      {replayError}
                    </div>
                  )}

                  {/* Replay History Pills */}
                  {replayHistory.length > 0 && (
                    <div className="space-y-3 pt-1">
                      <div className="flex items-center gap-1.5 overflow-x-auto no-scrollbar">
                        {replayHistory.map((item, idx) => (
                          <button
                            key={idx}
                            onClick={() => setActiveReplayIdx(idx)}
                            className={`px-2.5 py-1 rounded-full text-[10px] font-mono border shrink-0 transition ${
                              idx === activeReplayIdx
                                ? 'bg-emerald-500/20 border-emerald-500/50 text-emerald-200'
                                : 'bg-canvas border-border text-slate-400'
                            }`}
                          >
                            #{replayHistory.length - idx} · {item.status_code} · {Math.round(item.duration_ms)}ms
                          </button>
                        ))}
                      </div>

                      {activeReplay && (
                        <div className="rounded-2xl bg-canvas border border-emerald-500/35 p-3 space-y-3">
                          <div className="flex items-center justify-between gap-2 flex-wrap">
                            <div className="flex items-center gap-2">
                              <span className={`text-sm font-mono font-bold ${statusColor(activeReplay.status_code)}`}>
                                {activeReplay.status_code} {activeReplay.status_text}
                              </span>
                              <span className="text-[10px] px-1.5 py-0.5 rounded bg-elevated border border-border text-slate-300">
                                {activeReplay.http_version}
                              </span>
                              <span className="text-[11px] text-slate-400 font-mono">
                                {Math.round(activeReplay.duration_ms)} ms · {formatBytes(activeReplay.size_bytes)}
                              </span>
                            </div>
                            <div className="flex items-center gap-1.5">
                              {activeReplay.curl && (
                                <button
                                  onClick={() => copyText(activeReplay.curl, '重放 cURL')}
                                  className="text-[10px] px-2 py-1 rounded-lg bg-elevated border border-border text-sky-300 flex items-center gap-1"
                                >
                                  <Copy className="w-3 h-3" /> cURL
                                </button>
                              )}
                              {activeReplay.body?.text && (
                                <button
                                  onClick={() => copyText(activeReplay.body.text!, '重放响应体')}
                                  className="text-[10px] px-2 py-1 rounded-lg bg-elevated border border-border text-emerald-300 flex items-center gap-1"
                                >
                                  <Copy className="w-3 h-3" /> 响应体
                                </button>
                              )}
                            </div>
                          </div>

                          {/* Contrast with original captured response */}
                          <div className="grid grid-cols-2 gap-2 text-[10px] bg-elevated/70 rounded-xl p-2 font-mono">
                            <div>
                              <span className="text-slate-500">原始：</span>
                              <span className={statusColor(detail.flow.response?.status_code || 0)}>
                                {detail.flow.response?.status_code || '-'}
                              </span>{' '}
                              <span className="text-slate-400">
                                ({formatBytes(detail.flow.response?.body_size || 0)})
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500">重放：</span>
                              <span className={statusColor(activeReplay.status_code)}>
                                {activeReplay.status_code}
                              </span>{' '}
                              <span className="text-slate-400">
                                ({formatBytes(activeReplay.size_bytes)})
                              </span>
                            </div>
                          </div>

                          {(activeReplay.remote_addr || activeReplay.effective_url !== replayUrl.trim()) && (
                            <div className="text-[10px] text-slate-400 font-mono space-y-0.5 break-all">
                              {activeReplay.remote_addr && <div>Remote: {activeReplay.remote_addr}</div>}
                              {activeReplay.effective_url !== replayUrl.trim() && (
                                <div>Redirected: {activeReplay.effective_url}</div>
                              )}
                            </div>
                          )}

                          <HeadersBlock headers={activeReplay.headers} />
                          <BodyRenderer body={activeReplay.body} />
                        </div>
                      )}
                    </div>
                  )}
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
  const copyHeaders = () => {
    const raw = entries.map(([k, v]) => `${k}: ${v}`).join('\n');
    navigator.clipboard?.writeText(raw).then(
      () => ksuToast('已复制全部 Headers'),
      () => ksuToast('复制失败'),
    );
  };
  return (
    <div className="bg-canvas/85 border border-white/[0.07] rounded-xl p-3 space-y-1">
      <div className="flex items-center justify-between mb-1">
        <span className="text-[11px] font-semibold text-slate-300">Headers ({entries.length})</span>
        <button
          onClick={copyHeaders}
          className="text-[10px] text-sky-400 hover:text-sky-300 flex items-center gap-0.5"
        >
          <Copy className="w-3 h-3" /> 复制
        </button>
      </div>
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
