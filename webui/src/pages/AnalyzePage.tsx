import React, { useEffect, useState } from 'react';
import {
  Eye,
  EyeOff,
  Search,
  GitCompare,
  ShieldAlert,
  Globe,
  PieChart,
  ExternalLink,
  Layers,
} from 'lucide-react';
import { CanaryHit, DiffReport, DigestReport, Finding, SessionMeta } from '../types';
import { apiRequest, ksuToast } from '../bridge/client';
import { formatBytes, severityColor } from '../presets';

interface Props {
  sessionId: string | null;
  sessions: SessionMeta[];
  initialCanary: string;
  defaultShowValues?: boolean;
  onOpenFlow?: (flowRef: string) => void;
}

export const AnalyzePage: React.FC<Props> = ({
  sessionId,
  sessions,
  initialCanary,
  defaultShowValues = false,
  onOpenFlow,
}) => {
  const [sub, setSub] = useState<'digest' | 'findings' | 'canary' | 'diff'>(
    initialCanary ? 'canary' : 'digest',
  );
  const [digest, setDigest] = useState<DigestReport | null>(null);
  const [digestError, setDigestError] = useState(false);
  const [retry, setRetry] = useState(0);
  const [metric, setMetric] = useState<'bytes' | 'flows'>('bytes');
  const [findings, setFindings] = useState<Finding[]>([]);
  const [showValues, setShowValues] = useState(defaultShowValues);
  const [catFilter, setCatFilter] = useState('all');

  const [canaryInput, setCanaryInput] = useState(initialCanary || '');
  const [canaryHits, setCanaryHits] = useState<CanaryHit[] | null>(null);

  const [diffMode, setDiffMode] = useState<'sessions' | 'phases'>('sessions');
  const [sessionB, setSessionB] = useState<string>('');
  const [phaseA, setPhaseA] = useState('');
  const [phaseB, setPhaseB] = useState('');
  const [diff, setDiff] = useState<DiffReport | null>(null);

  const currentMeta = sessions.find((s) => s.id === sessionId);
  const otherSessions = sessions.filter((s) => s.id !== sessionId);
  const phases = currentMeta?.phases || [];

  useEffect(() => {
    setShowValues(defaultShowValues);
  }, [defaultShowValues]);

  useEffect(() => {
    if (initialCanary) {
      setCanaryInput(initialCanary);
      setSub('canary');
    }
  }, [initialCanary]);

  useEffect(() => {
    if (otherSessions.length > 0 && !otherSessions.some((s) => s.id === sessionB)) {
      setSessionB(otherSessions[0].id);
    }
  }, [otherSessions, sessionB]);

  useEffect(() => {
    if (phases.length >= 2) {
      setPhaseA(phases[0].label);
      setPhaseB(phases[1].label);
    } else if (phases.length === 1) {
      setPhaseA(phases[0].label);
      setPhaseB(phases[0].label);
    } else {
      setPhaseA('');
      setPhaseB('');
    }
  }, [sessionId, phases.length]);

  useEffect(() => {
    if (!sessionId) return;
    let cancelled = false;
    setDigest(null);
    setDigestError(false);
    apiRequest<{ digest: DigestReport }>('GET', `/api/sessions/${sessionId}/digest`)
      .then((r) => { if (!cancelled) setDigest(r.digest); })
      .catch(() => { if (!cancelled) setDigestError(true); });
    return () => { cancelled = true; };
  }, [sessionId, retry]);

  useEffect(() => {
    if (!sessionId) return;
    const qs = `?show_values=${showValues}&category=${catFilter}`;
    apiRequest<{ findings: Finding[] }>('GET', `/api/sessions/${sessionId}/findings${qs}`)
      .then((r) => setFindings(r.findings || []))
      .catch(() => {});
  }, [sessionId, showValues, catFilter]);

  const runCanary = async () => {
    if (!sessionId) return;
    if (!canaryInput.trim()) {
      ksuToast('请输入要追踪的特征值');
      return;
    }
    try {
      const res = await apiRequest<{ hits: CanaryHit[] }>('POST', `/api/sessions/${sessionId}/canary`, {
        queries: [{ value: canaryInput.trim(), kind: 'free', label: '追踪值' }],
      });
      setCanaryHits(res.hits || []);
      ksuToast(`发现 ${res.hits?.length || 0} 处匹配泄露`);
    } catch (e) {
      ksuToast(`追踪失败: ${e}`);
    }
  };

  const runDiff = async () => {
    if (!sessionId) return;
    try {
      const body =
        diffMode === 'sessions'
          ? { session_a: sessionId, session_b: sessionB }
          : { session_a: sessionId, phase_a: phaseA, phase_b: phaseB };
      if (diffMode === 'sessions' && !sessionB) {
        ksuToast('需要至少两个历史会话才能执行跨会话对比');
        return;
      }
      if (diffMode === 'phases' && (!phaseA || !phaseB)) {
        ksuToast('当前会话尚未记录阶段标签，请在抓包时使用「打标」或切换跨会话对比');
        return;
      }
      const res = await apiRequest<{ diff: DiffReport }>('POST', '/api/diff', body);
      setDiff(res.diff);
    } catch (e) {
      ksuToast(`对比失败: ${e}`);
    }
  };

  if (!sessionId) {
    return (
      <div className="card p-8 text-center text-xs text-slate-400">
        请先在“会话”页面选择一个抓包会话或开始新抓包。
      </div>
    );
  }

  const totalParty =
    (digest?.party_breakdown.first_party_flows || 0) +
    (digest?.party_breakdown.third_party_flows || 0) +
    (digest?.party_breakdown.tracker_flows || 0) || 1;

  return (
    <div className="space-y-3 pb-4">
      <div className="grid grid-cols-4 gap-1 bg-surface/90 backdrop-blur-md p-1 rounded-2xl border border-white/[0.07]">
        {[
          { id: 'digest', label: '全景摘要', icon: PieChart },
          { id: 'findings', label: `安全(${findings.length})`, icon: ShieldAlert },
          { id: 'canary', label: '金丝雀', icon: Search },
          { id: 'diff', label: '差异对比', icon: GitCompare },
        ].map((t) => (
          <button
            key={t.id}
            onClick={() => setSub(t.id as typeof sub)}
            className={`py-2 rounded-xl text-[11px] font-medium flex flex-col items-center gap-0.5 transition-all ${
              sub === t.id
                ? 'bg-gradient-to-b from-sky-400 to-cyan-400 text-slate-950 font-semibold shadow-glowSky'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <t.icon className="w-3.5 h-3.5" />
            {t.label}
          </button>
        ))}
      </div>

      {sub === 'digest' && !digest && <div role="status" className="card p-6 text-center text-sm text-slate-400">
        {digestError ? <>摘要加载失败 <button className="text-sky-300 p-2" onClick={() => setRetry(n => n+1)}>重试</button></> : '正在加载摘要…'}
      </div>}
      {sub === 'digest' && digest && (
        <div className="grid gap-3 lg:grid-cols-2 items-start animate-fade-in">
          {/* Summary KPI Grid */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-center lg:col-span-2">
            <KpiCard label="总流数" value={digest.flows_total} />
            <KpiCard label="通信域名" value={digest.hosts.length} accent="text-sky-300" />
            <KpiCard label="安全告警" value={digest.findings_total} accent="text-amber-300" />
            <KpiCard label="总流量" value={formatBytes(digest.total_bytes)} accent="text-emerald-300" />
          </div>

          {/* Party breakdown */}
          <div className="card p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold flex items-center gap-1.5">
                <Globe className="w-4 h-4 text-sky-400" /> 通信方分布
              </h3>
              <span className="text-[11px] text-slate-400 tabular-nums">{digest.flows_total} 条</span>
            </div>
            <div className="h-3 rounded-full overflow-hidden flex bg-canvas border border-white/[0.06]">
              <div
                style={{ width: `${(digest.party_breakdown.first_party_flows / totalParty) * 100}%` }}
                className="bg-emerald-400 transition-all"
              />
              <div
                style={{ width: `${(digest.party_breakdown.third_party_flows / totalParty) * 100}%` }}
                className="bg-sky-400 transition-all"
              />
              <div
                style={{ width: `${(digest.party_breakdown.tracker_flows / totalParty) * 100}%` }}
                className="bg-rose-400 transition-all"
              />
            </div>
            <div className="grid grid-cols-3 gap-2 text-center text-[11px] tabular-nums">
              <div className="card-subtle py-1.5 text-emerald-300">第一方 {digest.party_breakdown.first_party_flows}</div>
              <div className="card-subtle py-1.5 text-sky-300">第三方 {digest.party_breakdown.third_party_flows}</div>
              <div className="card-subtle py-1.5 text-rose-300">追踪器 {digest.party_breakdown.tracker_flows}</div>
            </div>
          </div>

          <div className="card p-4 space-y-3">
            <h3 className="text-sm font-semibold">协议分布</h3>
            {!Object.keys(digest.protocols).length && <p className="text-xs text-slate-400">暂无协议记录</p>}
            {Object.entries(digest.protocols).sort((a,b) => b[1]-a[1]).map(([name,count]) =>
              <div key={name} className="flex items-center gap-3 text-xs tabular-nums">
                <span className="w-20 truncate" title={name}>{name}</span>
                <div className="flex-1 rounded-full overflow-hidden h-2 bg-elevated">
                  <div className="h-full bg-sky-400 rounded-full" style={{width: Math.min(100,100*count/Math.max(1,digest.flows_total))+'%'}} />
                </div>
                <span>{count} 条</span>
              </div>)}
          </div>
          {/* SDK Ranking */}
          {digest.sdks.length > 0 && (
            <div className="card p-4 space-y-2">
              <h3 className="text-xs font-semibold text-violet-300 flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5" /> 发起方 SDK 归因排行
              </h3>
              {digest.sdks.map((s) => (
                <div key={s.sdk} className="flex items-center justify-between text-xs card-subtle p-2.5">
                  <div>
                    <div className="font-medium text-slate-100">{s.sdk}</div>
                    <div className="text-[10px] text-slate-400">{s.vendor} · {s.category}</div>
                  </div>
                  <div className="text-right font-mono text-[11px] tabular-nums">
                    <div>{s.flows} flows</div>
                    <div className="text-slate-500">{formatBytes(s.bytes)}</div>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Top Hosts */}
          <div className="card p-4 space-y-2">
            <div className="flex items-center justify-between flex-wrap">
              <h3 className="text-sm font-semibold">域名排行 · 前 {Math.min(15,digest.hosts.length)}</h3>
              <select aria-label="域名排序" className="input-field p-2 text-xs" value={metric} onChange={e => setMetric(e.target.value === 'flows' ? 'flows' : 'bytes')}>
                <option value="bytes">按流量</option><option value="flows">按条数</option>
              </select>
            </div>
            {[...digest.hosts].sort((a,b) => b[metric]-a[metric]).slice(0, 15).map((h, i, ranked) => (
              <div key={h.host} className="flex items-center justify-between gap-2 card-subtle p-2.5 text-xs">
                <div className="min-w-0 flex-1">
                  <div title={h.host} className="font-mono truncate text-slate-100">{h.host}</div>
                  <div className="mt-2 h-1 rounded-full bg-elevated"><div className="rounded-full h-full bg-emerald-400" style={{width: 100*h[metric]/Math.max(1,ranked[0][metric])+'%'}} /></div>
                  <div className="text-[10px] text-slate-400 flex gap-1.5 mt-0.5">
                    <span className={h.party === 'tracker' ? 'text-rose-400' : h.party === 'first_party' ? 'text-emerald-400' : 'text-sky-400'}>
                      {h.party === 'first_party' ? '第一方' : h.party === 'third_party' ? '第三方' : h.party === 'tracker' ? '追踪器' : h.party}
                    </span>
                    {h.owner !== 'Unknown' && <span>· {h.owner}</span>}
                  </div>
                </div>
                <div className="text-right text-[10px] font-mono text-slate-400 shrink-0 tabular-nums">
                  <div>{h.flows} 条</div>
                  <div>{formatBytes(h.bytes)}</div>
                </div>
              </div>
            ))}
          </div>

          {/* Normalized Endpoints */}
          <div className="card p-4 space-y-2">
            <h3 className="text-xs font-semibold text-slate-200">归一化 API 端点 ({digest.endpoints.length})</h3>
            {!digest.endpoints.length && <p className="text-xs text-slate-400">当前会话没有可归类的 API 端点</p>}
            {digest.endpoints.slice(0, 15).map((ep, i) => (
              <button
                key={i}
                onClick={() => ep.flow_ref && onOpenFlow?.(ep.flow_ref)}
                className="w-full text-left card-subtle hover:border-sky-400/40 p-2.5 space-y-1 transition"
              >
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="font-mono text-sky-300 truncate">{ep.method} {ep.path}</span>
                  <span className="text-slate-400 shrink-0 font-mono tabular-nums">×{ep.count}</span>
                </div>
                <div className="flex items-center justify-between text-[10px] text-slate-500">
                  <span className="truncate">{ep.host}</span>
                  {ep.flow_ref && <span className="text-sky-400 font-mono shrink-0 ml-2">{ep.flow_ref} →</span>}
                </div>
              </button>
            ))}
          </div>
        </div>
      )}

      {sub === 'findings' && (
        <div className="space-y-3 animate-fade-in">
          <div className="flex items-center justify-between gap-2">
            <div className="flex gap-1.5 overflow-x-auto no-scrollbar">
              {[
                { id: 'all', label: '全部' },
                { id: 'secret', label: '凭据密钥' },
                { id: 'pii', label: '隐私PII' },
                { id: 'network', label: 'IOC' },
                { id: 'protocol', label: 'Protobuf' },
              ].map((c) => (
                <button
                  key={c.id}
                  onClick={() => setCatFilter(c.id)}
                  className={`px-2.5 py-1 rounded-full text-[11px] border shrink-0 transition ${
                    catFilter === c.id ? 'bg-sky-400 text-slate-950 font-semibold border-sky-300' : 'bg-surface border-white/[0.08] text-slate-300'
                  }`}
                >
                  {c.label}
                </button>
              ))}
            </div>
            <button
              onClick={() => setShowValues((v) => !v)}
              className="btn-ghost px-2.5 py-1 text-[11px] flex items-center gap-1 shrink-0"
            >
              {showValues ? <EyeOff className="w-3.5 h-3.5 text-amber-400" /> : <Eye className="w-3.5 h-3.5" />}
              {showValues ? '脱敏' : '原文'}
            </button>
          </div>

          <div className="space-y-2">
            {findings.map((f, idx) => (
              <div key={idx} className="card p-3.5 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className={`text-[10px] px-2 py-0.5 rounded-full border uppercase shrink-0 ${severityColor(f.severity)}`}>
                      {f.severity}
                    </span>
                    <span className="text-xs font-semibold truncate">{f.title}</span>
                  </div>
                  {f.flow_ref && (
                    <button
                      onClick={() => onOpenFlow?.(f.flow_ref!)}
                      className="text-[10px] font-mono text-sky-300 hover:text-sky-200 px-2 py-0.5 rounded-md bg-sky-500/15 border border-sky-500/30 flex items-center gap-1 shrink-0"
                    >
                      {f.flow_ref} <ExternalLink className="w-2.5 h-2.5" />
                    </button>
                  )}
                </div>
                <div className="text-[11px] text-slate-400 break-all">{f.description}</div>
                <div className="flex flex-wrap gap-1.5 pt-0.5">
                  <span className="text-[10px] px-1.5 py-0.5 rounded bg-elevated text-slate-400">{f.source}</span>
                  {Array.isArray(f.metadata?.compliance) &&
                    (f.metadata.compliance as string[]).map((c) => (
                      <span key={c} className="text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300">
                        {c}
                      </span>
                    ))}
                </div>
              </div>
            ))}
            {findings.length === 0 && (
              <div className="card p-8 text-center text-xs text-slate-500">当前筛选条件下无安全/隐私告警</div>
            )}
          </div>
        </div>
      )}

      {sub === 'canary' && (
        <div className="space-y-3 animate-fade-in">
          <div className="card p-4 space-y-3">
            <div className="text-xs text-slate-300 leading-relaxed">
              输入敏感值（如手机号、邮箱、IMEI、OAID、Token），自动派生{' '}
              <span className="text-sky-300 font-medium">原文 / URL / Base64 / Hex / MD5 / SHA-1 / SHA-256</span>{' '}
              7 种变形追踪全会话泄露点：
            </div>
            <div className="flex gap-2">
              <input
                value={canaryInput}
                onChange={(e) => setCanaryInput(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && runCanary()}
                placeholder="输入待追踪特征值，例如手机号 / Token / 邮箱..."
                className="input-field flex-1 px-3 py-2 text-xs font-mono"
              />
              <button onClick={runCanary} className="btn-primary px-4 py-2 text-xs shrink-0">
                开始追踪
              </button>
            </div>
          </div>
          {canaryHits && (
            <div className="space-y-2">
              {canaryHits.map((h, i) => (
                <div key={i} className="card p-3.5 space-y-1.5">
                  <div className="flex items-center justify-between text-xs gap-2">
                    <span className="font-mono text-rose-300 px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/30 text-[10px]">
                      {h.transform}
                    </span>
                    <button
                      onClick={() => onOpenFlow?.(h.flow_ref)}
                      className="text-[10px] text-sky-300 hover:text-sky-200 font-mono flex items-center gap-1"
                    >
                      {h.flow_ref} · {h.location} <ExternalLink className="w-2.5 h-2.5" />
                    </button>
                  </div>
                  <div className="text-[11px] font-medium text-slate-200">{h.host}</div>
                  <pre className="text-[10px] bg-canvas/85 border border-white/[0.06] p-2.5 rounded-xl text-slate-400 overflow-x-auto">
                    {h.snippet}
                  </pre>
                </div>
              ))}
              {canaryHits.length === 0 && (
                <div className="card p-6 text-center text-xs text-emerald-400">
                  未检测到该特征值在任何明文报文中泄露。
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {sub === 'diff' && (
        <div className="space-y-3 animate-fade-in">
          <div className="card p-4 space-y-3 text-xs">
            <div className="grid grid-cols-2 p-1 rounded-xl bg-canvas/85 border border-white/[0.07] text-[11px]">
              <button
                onClick={() => {
                  setDiffMode('sessions');
                  setDiff(null);
                }}
                className={`py-1.5 rounded-lg font-medium transition ${
                  diffMode === 'sessions' ? 'bg-sky-400/20 text-sky-200 border border-sky-400/40' : 'text-slate-400'
                }`}
              >
                跨会话对比 (A vs B)
              </button>
              <button
                onClick={() => {
                  setDiffMode('phases');
                  setDiff(null);
                }}
                className={`py-1.5 rounded-lg font-medium transition ${
                  diffMode === 'phases' ? 'bg-sky-400/20 text-sky-200 border border-sky-400/40' : 'text-slate-400'
                }`}
              >
                会话内阶段对比
              </button>
            </div>

            {diffMode === 'sessions' ? (
              <div className="space-y-2">
                <div className="text-[11px] text-slate-400">
                  基准会话 A：<span className="text-sky-300 font-mono">{currentMeta?.name || sessionId}</span>
                </div>
                <select
                  value={sessionB}
                  onChange={(e) => setSessionB(e.target.value)}
                  className="input-field w-full px-3 py-2 text-xs"
                >
                  {otherSessions.length === 0 ? (
                    <option value="">暂无其他历史会话可对比</option>
                  ) : (
                    otherSessions.map((s) => (
                      <option key={s.id} value={s.id}>
                        对比会话 B：{s.name} ({s.flow_count} flows · {s.id})
                      </option>
                    ))
                  )}
                </select>
              </div>
            ) : phases.length >= 2 ? (
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={phaseA}
                  onChange={(e) => setPhaseA(e.target.value)}
                  className="input-field px-2.5 py-2 text-xs"
                >
                  {phases.map((p) => (
                    <option key={p.label} value={p.label}>{p.label}</option>
                  ))}
                </select>
                <select
                  value={phaseB}
                  onChange={(e) => setPhaseB(e.target.value)}
                  className="input-field px-2.5 py-2 text-xs"
                >
                  {phases.map((p) => (
                    <option key={p.label} value={p.label}>{p.label}</option>
                  ))}
                </select>
              </div>
            ) : (
              <div className="text-[11px] text-slate-400 bg-canvas/70 border border-white/[0.06] rounded-xl p-3">
                当前会话仅有 {phases.length} 个阶段标签。在抓包时点击「打标」记录至少 2 个阶段后即可做阶段内对比，或直接切换到「跨会话对比」。
              </div>
            )}

            <button onClick={runDiff} className="btn-primary w-full py-2.5 text-xs">
              生成 API 端点差异报告
            </button>
          </div>
          {diff && (
            <div className="space-y-2 text-xs animate-fade-in">
              <div className="grid grid-cols-3 gap-2 text-center tabular-nums">
                <KpiCard label="新增端点" value={diff.added.length} accent="text-emerald-300" />
                <KpiCard label="消失端点" value={diff.removed.length} accent="text-rose-300" />
                <KpiCard label="频次变化" value={diff.changed.length} accent="text-amber-300" />
              </div>
              {diff.added.length > 0 && (
                <div className="card p-3.5 space-y-1">
                  <div className="font-semibold text-emerald-300 mb-1">新增端点 ({diff.added.length})</div>
                  {diff.added.map((e, i) => (
                    <div key={i} className="font-mono text-[11px] text-slate-200 break-all">
                      + {e.method} {e.host}{e.path} (×{e.count})
                    </div>
                  ))}
                </div>
              )}
              {diff.removed.length > 0 && (
                <div className="card p-3.5 space-y-1">
                  <div className="font-semibold text-rose-300 mb-1">消失端点 ({diff.removed.length})</div>
                  {diff.removed.map((e, i) => (
                    <div key={i} className="font-mono text-[11px] text-slate-400 break-all">
                      - {e.method} {e.host}{e.path}
                    </div>
                  ))}
                </div>
              )}
              {diff.changed.length > 0 && (
                <div className="card p-3.5 space-y-1">
                  <div className="font-semibold text-amber-300 mb-1">变化端点 ({diff.changed.length})</div>
                  {diff.changed.map((c, i) => (
                    <div key={i} className="font-mono text-[11px] text-slate-300 break-all">
                      ~ {c.after.method} {c.after.host}{c.after.path}: {c.before.count} → {c.after.count}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};

const KpiCard: React.FC<{ label: string; value: string | number; accent?: string }> = ({
  label,
  value,
  accent,
}) => (
  <div className="card p-2.5">
    <div className={`text-sm font-bold tabular-nums ${accent || 'text-slate-100'}`}>{value}</div>
    <div className="text-[10px] text-slate-400 mt-0.5">{label}</div>
  </div>
);
