import React, { useMemo, useState } from 'react';
import {
  Play,
  Square,
  Search,
  Sparkles,
  Flag,
  ChevronDown,
  ChevronUp,
  ShieldCheck,
  Radio,
  Cpu,
  Terminal,
  RefreshCw,
} from 'lucide-react';
import {
  AgentConfig,
  CaptureSessionOptions,
  CustomScript,
  PackageInfo,
  PresetId,
  ProbeReport,
  SessionMeta,
} from '../types';
import { getAppIconUrl, ksuToast } from '../bridge/client';
import { DEFAULT_AGENT_CONFIG, PRESETS, formatBytes } from '../presets';

interface Props {
  packages: PackageInfo[];
  onRefreshPackages: () => void;
  activeSession: SessionMeta | null;
  logs: Array<{ level: string; text: string }>;
  scripts: CustomScript[];
  onStartCapture: (opts: CaptureSessionOptions) => Promise<void>;
  onStopCapture: () => Promise<void>;
  onMarkPhase: (label: string) => Promise<void>;
  onProbe: (pkg: string) => Promise<ProbeReport>;
  deviceMode: CaptureSessionOptions['device_mode'];
}

export const CapturePage: React.FC<Props> = ({
  packages,
  onRefreshPackages,
  activeSession,
  logs,
  scripts,
  onStartCapture,
  onStopCapture,
  onMarkPhase,
  onProbe,
  deviceMode,
}) => {
  const [selectedPkg, setSelectedPkg] = useState<string>('com.example.shop');
  const [pkgFilter, setPkgFilter] = useState('');
  const [showPicker, setShowPicker] = useState(false);
  const [preset, setPreset] = useState<PresetId>('standard');
  const [spawn, setSpawn] = useState(true);
  const [childGating, setChildGating] = useState(true);
  const [enableTcpdump, setEnableTcpdump] = useState(false);
  const [enableMemscan, setEnableMemscan] = useState(false);
  const [selectedScripts, setSelectedScripts] = useState<string[]>([]);
  const [alsoPackages, setAlsoPackages] = useState('');
  const [agent, setAgent] = useState<AgentConfig>({ ...DEFAULT_AGENT_CONFIG });
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [phaseLabel, setPhaseLabel] = useState('');
  const [probe, setProbe] = useState<ProbeReport | null>(null);
  const [busy, setBusy] = useState(false);

  const selectedInfo = useMemo(
    () => packages.find((p) => p.packageName === selectedPkg),
    [packages, selectedPkg],
  );

  const filteredPackages = useMemo(() => {
    const q = pkgFilter.trim().toLowerCase();
    return packages
      .filter(
        (p) =>
          !q ||
          p.packageName.toLowerCase().includes(q) ||
          p.appLabel.toLowerCase().includes(q),
      )
      .slice(0, 80);
  }, [packages, pkgFilter]);

  const applyPreset = (id: PresetId) => {
    const found = PRESETS.find((p) => p.id === id);
    setPreset(id);
    if (found) {
      setAgent({ ...DEFAULT_AGENT_CONFIG, ...found.config });
      setEnableTcpdump(Boolean(found.enableTcpdump));
    }
  };

  const handleProbe = async () => {
    if (!selectedPkg) return;
    setBusy(true);
    try {
      const report = await onProbe(selectedPkg);
      setProbe(report);
      applyPreset(report.recommended_preset);
      ksuToast(`探测完成，推荐预设：${report.recommended_preset}`);
    } catch (e) {
      ksuToast(`探测失败: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleStart = async () => {
    if (!selectedPkg.trim()) {
      ksuToast('请先选择目标应用');
      return;
    }
    setBusy(true);
    try {
      await onStartCapture({
        target_package: selectedPkg.trim(),
        target_pids: [],
        also_packages: alsoPackages
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        spawn,
        child_gating: childGating,
        preset,
        device_mode: deviceMode,
        agent: { ...agent, spawned: spawn },
        enable_memscan: enableMemscan,
        custom_scripts: selectedScripts,
        enable_tcpdump: enableTcpdump,
        filter_infrastructure: true,
        note: '',
      });
    } catch (e) {
      ksuToast(`启动失败: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    try {
      await onStopCapture();
    } catch (e) {
      ksuToast(`停止失败: ${e}`);
    } finally {
      setBusy(false);
    }
  };

  const handlePhase = async () => {
    const lbl = phaseLabel.trim() || `step-${(activeSession?.phases.length || 0) + 1}`;
    try {
      await onMarkPhase(lbl);
      setPhaseLabel('');
      ksuToast(`已打标阶段：${lbl}`);
    } catch (e) {
      ksuToast(`打标失败: ${e}`);
    }
  };

  const iconUrl = getAppIconUrl(selectedPkg);

  return (
    <div className="space-y-4 pb-6">
      {/* Live Status Card */}
      {activeSession && (
        <div className="card p-4 border-emerald-500/40 bg-emerald-950/20 space-y-3">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <span className="relative flex h-3 w-3 shrink-0">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                <span className="relative inline-flex rounded-full h-3 w-3 bg-emerald-500" />
              </span>
              <div className="min-w-0">
                <div className="font-semibold text-emerald-300 text-sm truncate">
                  正在抓包：{activeSession.package}
                </div>
                <div className="text-[11px] text-slate-400">
                  PID: {activeSession.attached_pids.join(', ') || '等待附着'} · 预设 {activeSession.preset}
                </div>
              </div>
            </div>
            <button
              onClick={handleStop}
              disabled={busy}
              className="px-3.5 py-2 rounded-xl bg-rose-500 hover:bg-rose-400 text-white text-xs font-semibold flex items-center gap-1.5 shrink-0"
            >
              <Square className="w-3.5 h-3.5 fill-current" /> 优雅停止
            </button>
          </div>

          <div className="grid grid-cols-4 gap-2 text-center">
            <StatPill label="Flows" value={activeSession.flow_count} />
            <StatPill label="Keys" value={activeSession.key_count} accent="text-sky-300" />
            <StatPill label="高危" value={activeSession.high_or_crit_count} accent="text-rose-300" />
            <StatPill label="流量" value={formatBytes(activeSession.total_bytes)} />
          </div>

          {activeSession.detected_libraries.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {activeSession.detected_libraries.map((lib) => (
                <span
                  key={lib}
                  className="text-[10px] px-2 py-0.5 rounded-full bg-sky-500/15 border border-sky-500/30 text-sky-300"
                >
                  {lib}
                </span>
              ))}
            </div>
          )}

          <div className="flex gap-2">
            <input
              value={phaseLabel}
              onChange={(e) => setPhaseLabel(e.target.value)}
              placeholder="输入阶段标签，如：agree-privacy / login"
              className="flex-1 bg-canvas border border-border rounded-xl px-3 py-2 text-xs focus:outline-none focus:border-sky-500"
            />
            <button
              onClick={handlePhase}
              className="btn-ghost px-3 py-2 text-xs flex items-center gap-1 shrink-0"
            >
              <Flag className="w-3.5 h-3.5 text-amber-400" /> 打标
            </button>
          </div>
        </div>
      )}

      {/* Target Selector Card */}
      <div className="card p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold flex items-center gap-2">
            <Cpu className="w-4 h-4 text-sky-400" /> 目标应用
          </h2>
          <button
            onClick={onRefreshPackages}
            className="text-xs text-slate-400 hover:text-sky-300 flex items-center gap-1"
          >
            <RefreshCw className="w-3.5 h-3.5" /> 刷新
          </button>
        </div>

        <button
          onClick={() => setShowPicker((v) => !v)}
          className="w-full flex items-center justify-between gap-3 p-3 rounded-xl bg-elevated border border-border active:scale-[0.99] transition"
        >
          <div className="flex items-center gap-3 min-w-0 text-left">
            <div className="w-10 h-10 rounded-xl bg-sky-500/15 border border-sky-500/30 flex items-center justify-center overflow-hidden shrink-0">
              {iconUrl ? (
                <img src={iconUrl} alt="" className="w-full h-full object-cover" />
              ) : (
                <span className="text-sm font-bold text-sky-300">
                  {(selectedInfo?.appLabel || selectedPkg || '?').slice(0, 1).toUpperCase()}
                </span>
              )}
            </div>
            <div className="min-w-0">
              <div className="text-sm font-medium truncate flex items-center gap-2">
                {selectedInfo?.appLabel || selectedPkg || '点击选择应用'}
                {selectedInfo?.running && (
                  <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300">
                    运行中
                  </span>
                )}
              </div>
              <div className="text-[11px] text-slate-400 truncate font-mono">{selectedPkg}</div>
            </div>
          </div>
          {showPicker ? <ChevronUp className="w-4 h-4 text-slate-400" /> : <ChevronDown className="w-4 h-4 text-slate-400" />}
        </button>

        {showPicker && (
          <div className="space-y-2 pt-1">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
              <input
                value={pkgFilter}
                onChange={(e) => setPkgFilter(e.target.value)}
                placeholder="搜索应用名称或包名..."
                className="w-full bg-canvas border border-border rounded-xl pl-9 pr-3 py-2 text-xs focus:outline-none focus:border-sky-500"
              />
            </div>
            <div className="max-h-56 overflow-y-auto space-y-1.5 pr-1">
              {filteredPackages.map((p) => {
                const ic = getAppIconUrl(p.packageName);
                return (
                  <button
                    key={p.packageName}
                    onClick={() => {
                      setSelectedPkg(p.packageName);
                      setShowPicker(false);
                      setProbe(null);
                    }}
                    className={`w-full flex items-center gap-2.5 p-2 rounded-xl border text-left transition ${
                      selectedPkg === p.packageName
                        ? 'bg-sky-500/15 border-sky-500/50'
                        : 'bg-canvas border-border hover:bg-elevated'
                    }`}
                  >
                    <div className="w-8 h-8 rounded-lg bg-elevated flex items-center justify-center overflow-hidden shrink-0">
                      {ic ? (
                        <img src={ic} alt="" className="w-full h-full object-cover" />
                      ) : (
                        <span className="text-xs font-bold text-slate-300">
                          {p.appLabel.slice(0, 1).toUpperCase()}
                        </span>
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-medium truncate">{p.appLabel}</div>
                      <div className="text-[10px] text-slate-400 font-mono truncate">{p.packageName}</div>
                    </div>
                    {p.running && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 shrink-0">
                        PID {p.pids[0]}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        <div className="flex gap-2">
          <button
            onClick={handleProbe}
            disabled={busy}
            className="btn-ghost flex-1 py-2.5 text-xs font-medium flex items-center justify-center gap-1.5"
          >
            <Sparkles className="w-3.5 h-3.5 text-sky-400" /> 技术栈预探测
          </button>
          <button
            onClick={() => setSpawn((v) => !v)}
            className={`px-3 py-2.5 rounded-xl border text-xs font-medium ${
              spawn
                ? 'bg-sky-500/15 border-sky-500/40 text-sky-300'
                : 'bg-elevated border-border text-slate-300'
            }`}
          >
            {spawn ? 'Spawn 冷启动' : 'Attach 热附加'}
          </button>
        </div>

        {probe && (
          <div className="rounded-xl bg-canvas border border-border p-3 space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sky-300">探测结果</span>
              <span className="px-2 py-0.5 rounded-full bg-sky-500/20 text-sky-200 text-[10px]">
                推荐：{probe.recommended_preset}
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {probe.libraries.map((lib) => (
                <span
                  key={lib.name}
                  className={`px-2 py-0.5 rounded-md text-[10px] border ${
                    lib.category === 'anti_tamper'
                      ? 'bg-rose-500/15 border-rose-500/40 text-rose-300'
                      : 'bg-elevated border-border text-slate-300'
                  }`}
                >
                  {lib.name}
                </span>
              ))}
              {probe.libraries.length === 0 && (
                <span className="text-slate-500 text-[11px]">未发现特殊原生 TLS 库（使用系统 Conscrypt）</span>
              )}
            </div>
            {probe.reasons.map((r, i) => (
              <div key={i} className="text-[11px] text-slate-400">• {r}</div>
            ))}
          </div>
        )}
      </div>

      {/* Presets */}
      <div className="card p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" /> 一键抓包预设
          </h2>
          <span className="text-[10px] text-slate-400">
            {deviceMode.mode === 'local' ? 'Local 免端口直连' : `Remote ${deviceMode.address}`}
          </span>
        </div>
        <div className="grid grid-cols-1 gap-2">
          {PRESETS.map((p) => {
            const active = preset === p.id;
            return (
              <button
                key={p.id}
                onClick={() => applyPreset(p.id)}
                className={`text-left p-3 rounded-xl border transition ${
                  active
                    ? 'bg-sky-500/12 border-sky-500/60'
                    : 'bg-canvas border-border hover:bg-elevated'
                }`}
              >
                <div className="flex items-center justify-between mb-1">
                  <span className="text-xs font-semibold text-slate-100">{p.title}</span>
                  <span className="text-[10px] px-2 py-0.5 rounded-full bg-elevated text-sky-300 border border-border">
                    {p.badge}
                  </span>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">{p.description}</p>
              </button>
            );
          })}
        </div>
      </div>

      {/* Advanced Drawer */}
      <div className="card overflow-hidden">
        <button
          onClick={() => setShowAdvanced((v) => !v)}
          className="w-full p-4 flex items-center justify-between text-sm font-semibold"
        >
          <span className="flex items-center gap-2">
            <Radio className="w-4 h-4 text-amber-400" /> 高级参数（friTap ABI v3）
          </span>
          {showAdvanced ? <ChevronUp className="w-4 h-4 text-slate-400" /> : <ChevronDown className="w-4 h-4 text-slate-400" />}
        </button>
        {showAdvanced && (
          <div className="px-4 pb-4 space-y-3 border-t border-border pt-3 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <Toggle label="Keylog 提取" checked={agent.keylog_enabled} onChange={(v) => setAgent({ ...agent, keylog_enabled: v })} />
              <Toggle label="明文 Hook" checked={agent.pcap_enabled} onChange={(v) => setAgent({ ...agent, pcap_enabled: v })} />
              <Toggle label="Anti-Root (授权测试)" checked={agent.anti_root} onChange={(v) => setAgent({ ...agent, anti_root: v })} />
              <Toggle label="SDK 调用栈归因" checked={agent.attribute_sdk} onChange={(v) => setAgent({ ...agent, attribute_sdk: v })} />
              <Toggle label="Modern 管道" checked={agent.use_modern} onChange={(v) => setAgent({ ...agent, use_modern: v })} />
              <Toggle label="Child Gating 子进程" checked={childGating} onChange={setChildGating} />
              <Toggle label="跳过 Loader Hook" checked={agent.no_loader_hook} onChange={(v) => setAgent({ ...agent, no_loader_hook: v })} />
              <Toggle label="PairIP-Safe" checked={agent.pairip_safe} onChange={(v) => setAgent({ ...agent, pairip_safe: v })} />
              <Toggle label="tcpdump 全流量" checked={enableTcpdump} onChange={setEnableTcpdump} />
              <Toggle label="堆内存扫描 MemScan" checked={enableMemscan} onChange={setEnableMemscan} />
              <Toggle label="QUIC Only" checked={agent.quic_only} onChange={(v) => setAgent({ ...agent, quic_only: v })} />
              <Toggle label="Debug 输出" checked={agent.debug_output} onChange={(v) => setAgent({ ...agent, debug_output: v })} />
            </div>

            <div className="space-y-1.5">
              <label className="text-[11px] text-slate-400">协议选择 (`protocol_select`)</label>
              <select
                value={agent.protocol_select}
                onChange={(e) => setAgent({ ...agent, protocol_select: e.target.value })}
                className="w-full bg-canvas border border-border rounded-xl px-3 py-2 text-xs"
              >
                <option value="tls">tls (TLS / HTTPS / QUIC / OHTTP)</option>
                <option value="auto">auto (自动检测全部协议)</option>
                <option value="all">all (全量注册协议)</option>
                <option value="mtproto">mtproto</option>
                <option value="ssh">ssh</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label className="text-[11px] text-slate-400">关联委托包名（逗号分隔，`--also-package`）</label>
              <input
                value={alsoPackages}
                onChange={(e) => setAlsoPackages(e.target.value)}
                placeholder="例如：com.google.android.googlequicksearchbox"
                className="w-full bg-canvas border border-border rounded-xl px-3 py-2 text-xs font-mono"
              />
            </div>

            {scripts.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-[11px] text-slate-400">前置自定义 Hook 脚本</div>
                <div className="flex flex-wrap gap-1.5">
                  {scripts.map((sc) => {
                    const checked = selectedScripts.includes(sc.name);
                    return (
                      <button
                        key={sc.name}
                        onClick={() =>
                          setSelectedScripts((prev) =>
                            checked ? prev.filter((x) => x !== sc.name) : [...prev, sc.name],
                          )
                        }
                        className={`px-2.5 py-1 rounded-lg border text-[11px] font-mono ${
                          checked
                            ? 'bg-sky-500/20 border-sky-500/50 text-sky-300'
                            : 'bg-canvas border-border text-slate-400'
                        }`}
                      >
                        {sc.name}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Primary CTA */}
      {!activeSession && (
        <button
          onClick={handleStart}
          disabled={busy || !selectedPkg}
          className="btn-primary w-full py-3.5 text-sm flex items-center justify-center gap-2 shadow-lg shadow-sky-500/20"
        >
          <Play className="w-4 h-4 fill-current" />
          {spawn ? '启动应用并开始抓包' : '附着进程并开始抓包'}
        </button>
      )}

      {/* Agent Console Logs */}
      {logs.length > 0 && (
        <div className="card p-3 space-y-2">
          <div className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
            <Terminal className="w-3.5 h-3.5 text-slate-400" /> 引擎日志
          </div>
          <div className="max-h-36 overflow-y-auto bg-canvas rounded-xl p-2.5 text-[10px] font-mono space-y-1">
            {logs.slice(-25).map((l, i) => (
              <div
                key={i}
                className={
                  l.level === 'error'
                    ? 'text-rose-400'
                    : l.level === 'warn'
                    ? 'text-amber-300'
                    : 'text-slate-400'
                }
              >
                [{l.level}] {l.text}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

const StatPill: React.FC<{ label: string; value: string | number; accent?: string }> = ({
  label,
  value,
  accent,
}) => (
  <div className="rounded-xl bg-canvas/80 border border-border/80 py-2 px-1">
    <div className={`text-sm font-bold ${accent || 'text-slate-100'}`}>{value}</div>
    <div className="text-[10px] text-slate-400">{label}</div>
  </div>
);

const Toggle: React.FC<{ label: string; checked: boolean; onChange: (v: boolean) => void }> = ({
  label,
  checked,
  onChange,
}) => (
  <button
    onClick={() => onChange(!checked)}
    className={`flex items-center justify-between px-3 py-2 rounded-xl border text-[11px] transition ${
      checked
        ? 'bg-sky-500/15 border-sky-500/40 text-sky-200'
        : 'bg-canvas border-border text-slate-400'
    }`}
  >
    <span className="truncate">{label}</span>
    <span
      className={`w-6 h-3.5 rounded-full relative shrink-0 ml-2 transition ${
        checked ? 'bg-sky-400' : 'bg-slate-700'
      }`}
    >
      <span
        className={`absolute top-0.5 w-2.5 h-2.5 rounded-full bg-white transition-all ${
          checked ? 'left-3' : 'left-0.5'
        }`}
      />
    </span>
  </button>
);
