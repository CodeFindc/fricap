import React, { useEffect, useState } from 'react';
import { Eye, EyeOff, Search, GitCompare, ShieldAlert, Globe, PieChart } from 'lucide-react';
import { CanaryHit, DiffReport, DigestReport, Finding, SessionMeta } from '../types';
import { apiRequest, ksuToast } from '../bridge/client';
import { formatBytes, severityColor } from '../presets';

interface Props {
  sessionId: string | null;
  sessions: SessionMeta[];
  initialCanary: string;
}

export const AnalyzePage: React.FC<Props> = ({ sessionId, sessions, initialCanary }) => {
  const [sub, setSub] = useState<'digest' | 'findings' | 'canary' | 'diff'>(
    initialCanary ? 'canary' : 'digest',
  );
  const [digest, setDigest] = useState<DigestReport | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [showValues, setShowValues] = useState(false);
  const [catFilter, setCatFilter] = useState('all');

  const [canaryInput, setCanaryInput] = useState(initialCanary || 'alice@example.com');
  const [canaryHits, setCanaryHits] = useState<CanaryHit[] | null>(null);

  const [phaseA, setPhaseA] = useState('cold-start');
  const [phaseB, setPhaseB] = useState('login');
  const [diff, setDiff] = useState<DiffReport | null>(null);

  const currentMeta = sessions.find((s) => s.id === sessionId);

  useEffect(() => {
    if (initialCanary) {
      setCanaryInput(initialCanary);
      setSub('canary');
    }
  }, [initialCanary]);

  useEffect(() => {
    if (!sessionId) return;
    apiRequest<{ digest: DigestReport }>('GET', `/api/sessions/${sessionId}/digest`)
      .then((r) => setDigest(r.digest))
      .catch(() => {});
  }, [sessionId]);

  useEffect(() => {
    if (!sessionId) return;
    const qs = `?show_values=${showValues}&category=${catFilter}`;
    apiRequest<{ findings: Finding[] }>('GET', `/api/sessions/${sessionId}/findings${qs}`)
      .then((r) => setFindings(r.findings || []))
      .catch(() => {});
  }, [sessionId, showValues, catFilter]);

  const runCanary = async () => {
    if (!sessionId || !canaryInput.trim()) return;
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
      const res = await apiRequest<{ diff: DiffReport }>('POST', '/api/diff', {
        session_a: sessionId,
        phase_a: phaseA,
        phase_b: phaseB,
      });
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
    <div className="space-y-3 pb-6">
      <div className="grid grid-cols-4 gap-1.5 bg-surface p-1 rounded-2xl border border-border">
        {[
          { id: 'digest', label: '全景摘要', icon: PieChart },
          { id: 'findings', label: '安全隐私', icon: ShieldAlert },
          { id: 'canary', label: '金丝雀', icon: Search },
          { id: 'diff', label: '阶段对比', icon: GitCompare },
        ].map((t) => (
          <button
            key={t.id}
            onClick={() => setSub(t.id as typeof sub)}
            className={`py-2 rounded-xl text-[11px] font-medium flex flex-col items-center gap-0.5 transition ${
              sub === t.id ? 'bg-sky-500 text-slate-950' : 'text-slate-400'
            }`}
          >
            <t.icon className="w-3.5 h-3.5" />
            {t.label}
          </button>
        ))}
      </div>

      {sub === 'digest' && digest && (
        <div className="space-y-3">
          {/* Party breakdown */}
          <div className="card p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold flex items-center gap-1.5">
                <Globe className="w-4 h-4 text-sky-400" /> 第一方 vs 追踪器分布
              </h3>
              <span className="text-[11px] text-slate-400">{formatBytes(digest.total_bytes)}</span>
            </div>
            <div className="h-3 rounded-full overflow-hidden flex bg-canvas">
              <div
                style={{ width: `${(digest.party_breakdown.first_party_flows / totalParty) * 100}%` }}
                className="bg-emerald-500"
              />
              <div
                style={{ width: `${(digest.party_breakdown.third_party_flows / totalParty) * 100}%` }}
                className="bg-sky-500"
              />
              <div
                style={{ width: `${(digest.party_breakdown.tracker_flows / totalParty) * 100}%` }}
                className="bg-rose-500"
              />
            </div>
            <div className="grid grid-cols-3 gap-2 text-center text-[11px]">
              <div className="text-emerald-300">第一方 {digest.party_breakdown.first_party_flows}</div>
              <div className="text-sky-300">第三方 {digest.party_breakdown.third_party_flows}</div>
              <div className="text-rose-300">追踪器 {digest.party_breakdown.tracker_flows}</div>
            </div>
          </div>

          {/* SDK Ranking */}
          {digest.sdks.length > 0 && (
            <div className="card p-4 space-y-2">
              <h3 className="text-xs font-semibold text-violet-300">发起方 SDK 归因排行</h3>
              {digest.sdks.map((s) => (
                <div key={s.sdk} className="flex items-center justify-between text-xs bg-canvas p-2.5 rounded-xl border border-border">
                  <div>
                    <div className="font-medium">{s.sdk}</div>
                    <div className="text-[10px] text-slate-400">{s.vendor} · {s.category}</div>
                  </div>
                  <div className="text-right font-mono text-[11px]">
                    <div>{s.flows} flows</div>
                    <div className="text-slate-500">{formatBytes(s.bytes)}</div>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Top Hosts */}
          <div className="card p-4 space-y-2">
            <h3 className="text-xs font-semibold text-slate-200">通信域名清单 ({digest.hosts.length})</h3>
            {digest.hosts.slice(0, 15).map((h) => (
              <div key={h.host} className="flex items-center justify-between gap-2 bg-canvas rounded-xl p-2.5 border border-border text-xs">
                <div className="min-w-0">
                  <div className="font-mono truncate">{h.host}</div>
                  <div className="text-[10px] text-slate-400 flex gap-1.5">
                    <span className={h.party === 'tracker' ? 'text-rose-400' : h.party === 'first_party' ? 'text-emerald-400' : 'text-sky-400'}>
                      {h.party}
                    </span>
                    {h.owner !== 'Unknown' && <span>{h.owner}</span>}
                  </div>
                </div>
                <div className="text-right text-[10px] font-mono text-slate-400 shrink-0">
                  <div>{h.flows} req</div>
                  <div>{formatBytes(h.bytes)}</div>
                </div>
              </div>
            ))}
          </div>

          {/* Normalized Endpoints */}
          <div className="card p-4 space-y-2">
            <h3 className="text-xs font-semibold text-slate-200">归一化 API 端点</h3>
            {digest.endpoints.slice(0, 15).map((ep, i) => (
              <div key={i} className="bg-canvas rounded-xl p-2.5 border border-border space-y-1">
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="font-mono text-sky-300 truncate">{ep.method} {ep.path}</span>
                  <span className="text-slate-400 shrink-0">×{ep.count}</span>
                </div>
                <div className="text-[10px] text-slate-500 truncate">{ep.host}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {sub === 'findings' && (
        <div className="space-y-3">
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
                  className={`px-2.5 py-1 rounded-full text-[11px] border shrink-0 ${
                    catFilter === c.id ? 'bg-sky-500 text-slate-950 border-sky-400' : 'bg-surface border-border text-slate-300'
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
              <div key={idx} className="card p-3 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className={`text-[10px] px-2 py-0.5 rounded-full border uppercase shrink-0 ${severityColor(f.severity)}`}>
                      {f.severity}
                    </span>
                    <span className="text-xs font-semibold truncate">{f.title}</span>
                  </div>
                  {f.flow_ref && <span className="text-[10px] font-mono text-sky-400 shrink-0">{f.flow_ref}</span>}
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
              <div className="card p-6 text-center text-xs text-slate-500">当前筛选无发现</div>
            )}
          </div>
        </div>
      )}

      {sub === 'canary' && (
        <div className="space-y-3">
          <div className="card p-4 space-y-3">
            <div className="text-xs text-slate-300">
              输入敏感值（如邮箱、手机号、IMEI、Token），自动派生 <b>原文 / URL / Base64 / Hex / MD5 / SHA-1 / SHA-256</b> 7 种变形追踪泄露点：
            </div>
            <div className="flex gap-2">
              <input
                value={canaryInput}
                onChange={(e) => setCanaryInput(e.target.value)}
                placeholder="输入待追踪特征值..."
                className="flex-1 bg-canvas border border-border rounded-xl px-3 py-2 text-xs font-mono"
              />
              <button onClick={runCanary} className="btn-primary px-4 py-2 text-xs shrink-0">
                追踪
              </button>
            </div>
          </div>
          {canaryHits && (
            <div className="space-y-2">
              {canaryHits.map((h, i) => (
                <div key={i} className="card p-3 space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-mono text-rose-300">{h.transform}</span>
                    <span className="text-[10px] text-sky-400">{h.flow_ref} · {h.location}</span>
                  </div>
                  <div className="text-[11px] font-medium text-slate-200">{h.host}</div>
                  <pre className="text-[10px] bg-canvas p-2 rounded-lg text-slate-400 overflow-x-auto">{h.snippet}</pre>
                </div>
              ))}
              {canaryHits.length === 0 && (
                <div className="card p-6 text-center text-xs text-emerald-400">未检测到该特征值在任何明文报文中泄露。</div>
              )}
            </div>
          )}
        </div>
      )}

      {sub === 'diff' && (
        <div className="space-y-3">
          <div className="card p-4 space-y-3 text-xs">
            <div className="text-slate-300">选择当前会话的两个阶段（Phase）进行 A/B API 端点差异对比：</div>
            <div className="grid grid-cols-2 gap-2">
              <select
                value={phaseA}
                onChange={(e) => setPhaseA(e.target.value)}
                className="bg-canvas border border-border rounded-xl px-2.5 py-2"
              >
                {(currentMeta?.phases || [{ label: 'cold-start' }]).map((p) => (
                  <option key={p.label} value={p.label}>{p.label}</option>
                ))}
              </select>
              <select
                value={phaseB}
                onChange={(e) => setPhaseB(e.target.value)}
                className="bg-canvas border border-border rounded-xl px-2.5 py-2"
              >
                {(currentMeta?.phases || [{ label: 'login' }]).map((p) => (
                  <option key={p.label} value={p.label}>{p.label}</option>
                ))}
              </select>
            </div>
            <button onClick={runDiff} className="btn-primary w-full py-2.5 text-xs">
              生成阶段差异报告
            </button>
          </div>
          {diff && (
            <div className="space-y-2 text-xs">
              <div className="card p-3">
                <div className="font-semibold text-emerald-300 mb-1.5">新增端点 ({diff.added.length})</div>
                {diff.added.map((e, i) => (
                  <div key={i} className="font-mono text-[11px] text-slate-200">+ {e.method} {e.host}{e.path} (×{e.count})</div>
                ))}
              </div>
              <div className="card p-3">
                <div className="font-semibold text-rose-300 mb-1.5">消失端点 ({diff.removed.length})</div>
                {diff.removed.map((e, i) => (
                  <div key={i} className="font-mono text-[11px] text-slate-400">- {e.method} {e.host}{e.path}</div>
                ))}
              </div>
              <div className="card p-3">
                <div className="font-semibold text-amber-300 mb-1.5">变化端点 ({diff.changed.length})</div>
                {diff.changed.map((c, i) => (
                  <div key={i} className="font-mono text-[11px] text-slate-300">
                    ~ {c.after.method} {c.after.host}{c.after.path}: {c.before.count} → {c.after.count}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
