import React, { useEffect, useMemo, useState } from 'react';
import {
  Play,
  Square,
  Search,
  Sparkles,
  Flag,
  ChevronDown,
  ChevronUp,
  ShieldCheck,
  SlidersHorizontal,
  Cpu,
  Terminal,
  RefreshCw,
  ArrowRight,
  Clock,
  FileText,
  Layers,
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
import { DEFAULT_AGENT_CONFIG, EBPF_PRESETS, PRESETS, formatBytes } from '../presets';

interface Props {
  packages: PackageInfo[];
  onRefreshPackages: () => void;
  activeSession: SessionMeta | null;
  logs: Array<{ level: string; text: string }>;
  scripts: CustomScript[];
  fridaEnabled: boolean;
  onStartCapture: (opts: CaptureSessionOptions) => Promise<void>;
  onStopCapture: () => Promise<void>;
  onMarkPhase: (label: string) => Promise<void>;
  onProbe: (pkg: string) => Promise<ProbeReport>;
  onGoToFlows: () => void;
  deviceMode: CaptureSessionOptions['device_mode'];
}

const DURATION_CHIPS = [
  { secs: null, label: '不限时' },
  { secs: 30, label: '30 秒' },
  { secs: 60, label: '1 分钟' },
  { secs: 180, label: '3 分钟' },
  { secs: 300, label: '5 分钟' },
];

export const CapturePage: React.FC<Props> = ({
  packages,
  onRefreshPackages,
  activeSession,
  logs,
  scripts,
  fridaEnabled,
  onStartCapture,
  onStopCapture,
  onMarkPhase,
  onProbe,
  onGoToFlows,
  deviceMode,
}) => {
  const isPureEbpf = !fridaEnabled || deviceMode.mode === 'ebpf';
  const activePresets = isPureEbpf ? EBPF_PRESETS : PRESETS;

  const [selectedPkg, setSelectedPkg] = useState<string>(() => {
    try {
      const saved = localStorage.getItem('fricap.selectedPkg');
      if (saved && saved !== 'com.example.shop') return saved;
    } catch {
      /* ignore */
    }
    return '';
  });
  const [selectedUid, setSelectedUid] = useState<number | null>(() => {
    try {
      const raw = localStorage.getItem('fricap.selectedUid');
      if (raw) {
        const n = Number(raw);
        if (Number.isFinite(n) && n > 0) return n;
      }
    } catch {
      /* ignore */
    }
    return null;
  });
  const [pkgFilter, setPkgFilter] = useState('');
  const [group, setGroup] = useState('全部');
  const [showDescriptions, setShowDescriptions] = useState(false);
  const readList = (key: string): string[] => {
    try {
      const data = JSON.parse(localStorage.getItem(key) || '[]');
      return Array.isArray(data) ? data.filter(v => typeof v === 'string') : [];
    } catch { return []; }
  };
  const [favorites, setFavorites] = useState(() => readList('fricap.favorites'));
  const [recent, setRecent] = useState(() => readList('fricap.recent'));
  const appKey = (p: PackageInfo) => JSON.stringify([p.packageName, p.uid, p.userId]);
  const [showPicker, setShowPicker] = useState(false);
  const [preset, setPreset] = useState<PresetId>(() => {
    try {
      const saved = (localStorage.getItem('fricap.preset') as PresetId) || 'standard';
      if (isPureEbpf && !EBPF_PRESETS.some((p) => p.id === saved)) return 'standard';
      return saved;
    } catch {
      return 'standard';
    }
  });
  const [ebpfTextSource, setEbpfTextSource] = useState<'pcapng' | 'hook'>(
    deviceMode.text_source || 'pcapng',
  );
  useEffect(() => {
    if (deviceMode.text_source) {
      setEbpfTextSource(deviceMode.text_source);
    }
  }, [deviceMode.text_source]);
  const [spawn, setSpawn] = useState<boolean>(() => {
    try {
      const v = localStorage.getItem('fricap.spawn');
      return v === null ? false : v === '1';
    } catch {
      return false;
    }
  });
  const [childGating, setChildGating] = useState(true);
  const [enableTcpdump, setEnableTcpdump] = useState(false);
  const [enableMemscan, setEnableMemscan] = useState(false);
  const [selectedScripts, setSelectedScripts] = useState<string[]>([]);
  const [alsoPackages, setAlsoPackages] = useState('');
  const [durationSecs, setDurationSecs] = useState<number | null>(null);
  const [sessionNote, setSessionNote] = useState('');
  const [overrideIface, setOverrideIface] = useState('');
  const [overrideLibssl, setOverrideLibssl] = useState('');
  const [agent, setAgent] = useState<AgentConfig>({ ...DEFAULT_AGENT_CONFIG });
  const [quicFallbackTcp, setQuicFallbackTcp] = useState<boolean>(() => {
    try {
      const v = localStorage.getItem('fricap.quicFallbackTcp');
      return v === null ? true : v === '1';
    } catch {
      return true;
    }
  });
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [phaseLabel, setPhaseLabel] = useState('');
  const [probe, setProbe] = useState<ProbeReport | null>(null);
  const [busy, setBusy] = useState(false);

  const selectedInfo = useMemo(() => {
    if (!selectedPkg) return undefined;
    if (selectedUid != null) {
      const exact = packages.find(
        (p) => p.packageName === selectedPkg && p.uid === selectedUid,
      );
      if (exact) return exact;
    }
    return (
      packages.find((p) => p.packageName === selectedPkg && !p.isClone) ||
      packages.find((p) => p.packageName === selectedPkg)
    );
  }, [packages, selectedPkg, selectedUid]);

  const filteredPackages = useMemo(() => {
    const q = pkgFilter.trim().toLowerCase();
    const keys = group === '收藏' ? favorites : group === '最近' ? recent : null;
    const byKey = new Map(packages.map(p => [appKey(p), p]));
    const list = keys ? keys.map(k => byKey.get(k)).filter((p): p is PackageInfo => !!p) : packages;
    return list
      .filter(
        (p) =>
          !q ||
          p.packageName.toLowerCase().includes(q) ||
          p.appLabel.toLowerCase().includes(q) ||
          String(p.uid || '').includes(q) ||
          (p.isClone && ('分身'.includes(q) || 'clone'.includes(q) || String(p.userId ?? '').includes(q))),
      )
      .slice(0, 100);
  }, [packages, pkgFilter, group, favorites, recent]);

  const applyPreset = (id: PresetId) => {
    const found = activePresets.find((p) => p.id === id);
    setPreset(id);
    try {
      localStorage.setItem('fricap.preset', id);
    } catch {
      /* ignore */
    }
    if (found) {
      setAgent({ ...DEFAULT_AGENT_CONFIG, ...found.config });
      setEnableTcpdump(Boolean(found.enableTcpdump));
      if (found.ebpfTextSource) {
        setEbpfTextSource(found.ebpfTextSource);
      }
    }
  };

  const handleProbe = async () => {
    if (!selectedPkg) {
      ksuToast('请先选择目标应用');
      return;
    }
    setBusy(true);
    try {
      const report = await onProbe(selectedPkg);
      setProbe(report);
      if (!isPureEbpf) {
        applyPreset(report.recommended_preset);
      }
      ksuToast(`探测完成，发现 ${report.libraries.length} 个原生 TLS/网络库`);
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
      const effectiveMode: CaptureSessionOptions['device_mode'] = isPureEbpf
        ? {
            mode: 'ebpf',
            text_source: ebpfTextSource,
            interface: overrideIface.trim() || deviceMode.interface || undefined,
            libssl: overrideLibssl.trim() || deviceMode.libssl || undefined,
          }
        : deviceMode;
      await onStartCapture({
        target_package: selectedPkg.trim(),
        target_uid: selectedUid ?? selectedInfo?.uid ?? null,
        target_pids: [],
        also_packages: alsoPackages
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        spawn,
        child_gating: childGating,
        preset,
        device_mode: effectiveMode,
        agent: { ...agent, spawned: spawn },
        enable_memscan: enableMemscan,
        custom_scripts: selectedScripts,
        enable_tcpdump: enableTcpdump,
        filter_infrastructure: true,
        duration_secs: durationSecs,
        quic_fallback_tcp: isPureEbpf ? quicFallbackTcp : false,
        note: sessionNote.trim(),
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
    <div className="space-y-4 pb-4">
      {/* Live Status Hero Card */}
      {activeSession && (
        <div className="card p-4 border-emerald-400/40 bg-gradient-to-br from-emerald-950/45 via-surface to-surface space-y-3.5 animate-fade-in">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <span className="relative flex h-3.5 w-3.5 shrink-0">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                <span className="relative inline-flex rounded-full h-3.5 w-3.5 bg-emerald-400" />
              </span>
              <div className="min-w-0">
                <div className="font-bold text-emerald-300 text-sm truncate">
                  正在抓包：{activeSession.name || activeSession.package}
                </div>
                <div className="text-[11px] text-slate-400 truncate mt-0.5">
                  {activeSession.attached_pids.length > 0
                    ? `PID ${activeSession.attached_pids.join(', ')}`
                    : 'eBPF 内核态旁观监听中'}{' '}
                  · 预设 {activeSession.preset}
                </div>
              </div>
            </div>
            <button
              onClick={handleStop}
              disabled={busy}
              className="px-3.5 py-2 rounded-xl bg-rose-500 hover:bg-rose-400 active:scale-[0.97] text-white text-xs font-semibold flex items-center gap-1.5 shrink-0 shadow-lg shadow-rose-500/25 transition"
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

          <div className="flex items-center justify-between gap-2">
            <div className="flex flex-wrap gap-1.5 min-w-0">
              {activeSession.detected_libraries.map((lib) => (
                <span
                  key={lib}
                  className="text-[10px] px-2 py-0.5 rounded-full bg-sky-500/15 border border-sky-500/30 text-sky-300"
                >
                  {lib}
                </span>
              ))}
            </div>
            <button
              onClick={onGoToFlows}
              className="px-3 py-1.5 rounded-xl bg-sky-400/15 hover:bg-sky-400/25 border border-sky-400/35 text-sky-300 text-[11px] font-semibold flex items-center gap-1 shrink-0 transition"
            >
              实时流量 <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="flex gap-2">
            <input
              value={phaseLabel}
              onChange={(e) => setPhaseLabel(e.target.value)}
              placeholder="打阶段标签便于对比，如：登录 / 下单"
              className="input-field flex-1 px-3 py-2 text-xs"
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

      {/* Target App Selector Card */}
      <div className="card p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold flex items-center gap-2">
            <Cpu className="w-4 h-4 text-sky-400" /> 目标应用
            <span className="text-[10px] font-normal text-slate-500">支持双开 / 分身</span>
          </h2>
          <button
            onClick={onRefreshPackages}
            className="text-xs text-slate-400 hover:text-sky-300 flex items-center gap-1 transition"
          >
            <RefreshCw className="w-3.5 h-3.5" /> 刷新列表
          </button>
        </div>

        <button
          aria-expanded={showPicker}
          onClick={() => setShowPicker((v) => !v)}
          className="w-full flex items-center justify-between gap-3 p-3 rounded-xl bg-elevated/80 hover:bg-elevated border border-white/[0.08] active:scale-[0.99] transition"
        >
          <div className="flex items-center gap-3 min-w-0 text-left">
            <div className="w-11 h-11 rounded-2xl bg-gradient-to-br from-sky-500/20 to-emerald-500/20 border border-white/[0.1] flex items-center justify-center overflow-hidden shrink-0">
              {iconUrl && selectedPkg ? (
                <img src={iconUrl} alt="" className="w-full h-full object-cover" />
              ) : (
                <span className="text-sm font-bold text-sky-300">
                  {(selectedInfo?.appLabel || selectedPkg || '?').slice(0, 1).toUpperCase()}
                </span>
              )}
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold truncate flex items-center gap-1.5">
                <span className="truncate">{selectedInfo?.appLabel || selectedPkg || '点击选择要抓包的应用'}</span>
                {selectedInfo?.isClone && (
                  <span className="text-[10px] px-1.5 py-0.5 rounded-md bg-amber-500/20 text-amber-300 border border-amber-500/30 shrink-0">
                    分身 {selectedInfo.userId}
                  </span>
                )}
                {selectedInfo?.running && (
                  <span className="text-[10px] px-1.5 py-0.5 rounded-md bg-emerald-500/20 text-emerald-300 shrink-0">
                    运行中
                  </span>
                )}
              </div>
              <div className="text-[11px] text-slate-400 truncate font-mono mt-0.5">
                {selectedPkg ? (
                  <>
                    {selectedPkg}
                    {selectedInfo?.uid ? ` · UID ${selectedInfo.uid}` : ''}
                  </>
                ) : (
                  '应用名、包名或 UID'
                )}
              </div>
            </div>
          </div>
          {showPicker ? <ChevronUp className="w-4 h-4 text-slate-400 shrink-0" /> : <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />}
        </button>

        {showPicker && (
          <div className="space-y-2 pt-1 animate-fade-in">
            <div className="relative">
              <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
              <input
                value={pkgFilter}
                onChange={(e) => setPkgFilter(e.target.value)}
                placeholder="搜索应用名称、包名、UID 或「分身」..."
                className="input-field w-full pl-9 pr-3 py-2 text-xs"
              />
            </div>
            <div className="flex items-center gap-1">
              {['全部', '收藏', '最近'].map(name => (
                <button key={name} aria-pressed={group === name} onClick={() => setGroup(name)}
                  className={`px-3 py-2 rounded-lg text-xs ${group === name ? 'bg-sky-400/15 text-sky-300' : 'text-slate-400'}`}>{name}</button>
              ))}
              {pkgFilter && <button className="ml-auto text-xs text-sky-300 p-2" onClick={() => setPkgFilter('')}>清空</button>}
            </div>
            <div key={group + ':' + pkgFilter} className="max-h-60 overflow-y-auto space-y-1.5 pr-0.5">
              {!filteredPackages.length && <p className="py-4 text-center text-xs text-slate-400">
                {pkgFilter ? '没有匹配的应用' : group === '收藏' ? '点击应用旁的星标即可收藏' : group === '最近' ? '尚未选择过应用' : '暂无应用，请刷新列表'}
              </p>}
              {filteredPackages.map((p) => {
                const ic = getAppIconUrl(p.packageName);
                const isSelected =
                  selectedPkg === p.packageName &&
                  (selectedUid == null ? !p.isClone : selectedUid === p.uid);
                const key = appKey(p);
                const starred = favorites.includes(key);
                return (
                  <div key={key} className="flex items-center">
                  <button style={{minWidth: 0}}
                    onClick={() => {
                      const next = [key, ...recent.filter(k => k !== key)].slice(0, 12);
                      setRecent(next);
                      try { localStorage.setItem('fricap.recent', JSON.stringify(next)); } catch {}
                      setPkgFilter('');
                      setSelectedPkg(p.packageName);
                      setSelectedUid(p.uid || null);
                      try {
                        localStorage.setItem('fricap.selectedPkg', p.packageName);
                        if (p.uid) {
                          localStorage.setItem('fricap.selectedUid', String(p.uid));
                        } else {
                          localStorage.removeItem('fricap.selectedUid');
                        }
                      } catch {
                        /* ignore */
                      }
                      setShowPicker(false);
                      setProbe(null);
                    }}
                    className={`w-full flex items-center gap-2.5 p-2.5 rounded-xl border text-left transition ${
                      isSelected
                        ? 'bg-sky-500/15 border-sky-400/50'
                        : 'bg-canvas/75 border-white/[0.06] hover:bg-elevated'
                    }`}
                  >
                    <div className="w-8 h-8 rounded-xl bg-elevated flex items-center justify-center overflow-hidden shrink-0">
                      {ic ? (
                        <img src={ic} alt="" className="w-full h-full object-cover" />
                      ) : (
                        <span className="text-xs font-bold text-slate-300">
                          {p.appLabel.slice(0, 1).toUpperCase()}
                        </span>
                      )}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-medium truncate flex items-center gap-1.5">
                        <span className="truncate">{p.appLabel}</span>
                        {p.isClone && (
                          <span className="text-[9px] px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-300 border border-amber-500/30 shrink-0">
                            分身 {p.userId}
                          </span>
                        )}
                      </div>
                      <div className="text-[10px] text-slate-400 font-mono truncate">
                        {p.packageName}
                        {p.uid ? ` · UID ${p.uid}` : ''}
                      </div>
                    </div>
                    {p.running && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 shrink-0 font-mono tabular-nums">
                        PID {p.pids[0]}
                      </span>
                    )}
                  </button>
                  <button aria-label={'收藏 ' + p.appLabel} aria-pressed={starred}
                    className={`w-11 h-11 shrink-0 text-xl ${starred ? 'text-yellow-300' : 'text-slate-400'}`}
                    onClick={() => {
                      const next = starred ? favorites.filter(k => k !== key) : [key, ...favorites];
                      setFavorites(next);
                      try { localStorage.setItem('fricap.favorites', JSON.stringify(next)); } catch {}
                    }}>{starred ? '★' : '☆'}</button>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Segmented launch mode + probe */}
        <div className="grid grid-cols-2 gap-2">
          <div className="grid grid-cols-2 p-1 rounded-xl bg-canvas/85 border border-white/[0.07] text-[11px]">
            <button
              onClick={() => {
                setSpawn(false);
                try { localStorage.setItem('fricap.spawn', '0'); } catch { /* ignore */ }
              }}
              className={`py-1.5 rounded-lg font-medium transition ${
                !spawn ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/35' : 'text-slate-400'
              }`}
            >
              热捕获
            </button>
            <button
              onClick={() => {
                setSpawn(true);
                try { localStorage.setItem('fricap.spawn', '1'); } catch { /* ignore */ }
              }}
              className={`py-1.5 rounded-lg font-medium transition ${
                spawn ? 'bg-sky-500/20 text-sky-300 border border-sky-500/35' : 'text-slate-400'
              }`}
            >
              冷启动
            </button>
          </div>
          <button
            onClick={handleProbe}
            disabled={busy || !selectedPkg}
            className="btn-ghost py-2 text-xs font-medium flex items-center justify-center gap-1.5"
          >
            <Sparkles className="w-3.5 h-3.5 text-sky-400" /> TLS 技术栈探测
          </button>
        </div>

        {probe && (
          <div className="card-subtle p-3 space-y-2 text-xs animate-fade-in">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sky-300 flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5" /> 探测结果
              </span>
              <span className="px-2 py-0.5 rounded-full bg-sky-500/15 text-sky-200 text-[10px] border border-sky-500/25">
                {probe.libraries.length} 个原生库
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {probe.libraries.map((lib) => (
                <span
                  key={lib.name}
                  className={`px-2 py-0.5 rounded-md text-[10px] border ${
                    lib.category === 'anti_tamper'
                      ? 'bg-rose-500/15 border-rose-500/35 text-rose-300'
                      : 'bg-elevated border-white/[0.07] text-slate-300'
                  }`}
                >
                  {lib.name}
                </span>
              ))}
              {probe.libraries.length === 0 && (
                <span className="text-slate-400 text-[11px]">使用系统 Conscrypt BoringSSL（eBPF 原生完美支持）</span>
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
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            抓包预设
          </h2>
          <button aria-expanded={showDescriptions} className="text-xs text-sky-300 py-2" onClick={() => setShowDescriptions(v => !v)}>
            {showDescriptions ? '收起说明' : '全部说明'}
          </button>
        </div>
        <div className="grid grid-cols-1 gap-2">
          {activePresets.map((p) => {
            const active = preset === p.id;
            return (
              <button
                key={p.id}
                onClick={() => applyPreset(p.id)}
                aria-pressed={active}
                className={`text-left px-3 py-2.5 rounded-xl border transition-colors ${
                  active
                    ? 'bg-gradient-to-r from-sky-500/15 to-emerald-500/10 border-sky-400/55 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]'
                    : 'bg-canvas/70 border-white/[0.06] hover:bg-elevated/70'
                }`}
              >
                <div className="flex flex-wrap gap-1 items-center justify-between">
                  <span className="text-[13px] font-semibold text-slate-100">{p.title}</span>
                  <span
                    className={`text-[10px] px-2 py-0.5 rounded-full border ${
                      active
                        ? 'bg-sky-400/20 text-sky-200 border-sky-400/40'
                        : 'bg-elevated text-slate-400 border-white/[0.07]'
                    }`}
                  >
                    {p.badge}
                  </span>
                </div>
                {(active || showDescriptions) && <p className="mt-1 text-xs text-slate-400 leading-relaxed">{p.description}</p>}
              </button>
            );
          })}
        </div>
      </div>

      {/* Real Advanced Options Drawer */}
      <div className="card overflow-hidden">
        <button
          onClick={() => setShowAdvanced((v) => !v)}
          className="w-full p-4 flex items-center justify-between text-sm font-semibold"
        >
          <span className="flex items-center gap-2">
            <SlidersHorizontal className="w-4 h-4 text-amber-400" />
            {isPureEbpf ? '更多选项 · 定时、备注、网卡' : '高级参数'}
          </span>
          {showAdvanced ? <ChevronUp className="w-4 h-4 text-slate-400" /> : <ChevronDown className="w-4 h-4 text-slate-400" />}
        </button>
        {showAdvanced && (
          <div className="px-4 pb-4 space-y-3 border-t border-white/[0.06] pt-3 text-xs animate-fade-in">
            {/* Auto-stop timer */}
            <div className="space-y-1.5">
              <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                <Clock className="w-3.5 h-3.5 text-sky-400" /> 自动停止定时（到点自动优雅保存）
              </div>
              <div className="flex gap-1.5 flex-wrap">
                {DURATION_CHIPS.map((d) => (
                  <button
                    key={String(d.secs)}
                    onClick={() => setDurationSecs(d.secs)}
                    className={`px-3 py-1.5 rounded-xl border text-[11px] font-medium transition ${
                      durationSecs === d.secs
                        ? 'bg-sky-400/20 border-sky-400/50 text-sky-200'
                        : 'bg-canvas/75 border-white/[0.07] text-slate-400'
                    }`}
                  >
                    {d.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Session Note */}
            <div className="space-y-1.5">
              <label className="text-[11px] text-slate-400 flex items-center gap-1.5">
                <FileText className="w-3.5 h-3.5 text-emerald-400" /> 会话备注（方便在历史列表区分）
              </label>
              <input
                value={sessionNote}
                onChange={(e) => setSessionNote(e.target.value)}
                placeholder="例如：测登录风控接口 / 支付回调抓包..."
                className="input-field w-full px-3 py-2 text-xs"
              />
            </div>

            {/* Pure eBPF real controls */}
            {isPureEbpf ? (
              <div className="space-y-2.5">
                <Toggle
                  label="QUIC 自动回退 TCP（仅对该 App 临时屏蔽 UDP 443，大幅提升小程序/抖音/Flutter 抓包率）"
                  checked={quicFallbackTcp}
                  onChange={(v) => {
                    setQuicFallbackTcp(v);
                    try {
                      localStorage.setItem('fricap.quicFallbackTcp', v ? '1' : '0');
                    } catch {
                      /* ignore */
                    }
                  }}
                />
                <Toggle
                  label="同步录制 tcpdump 原始网卡包（生成完整 PCAPNG）"
                  checked={enableTcpdump}
                  onChange={setEnableTcpdump}
                />
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <input
                    value={overrideIface}
                    onChange={(e) => setOverrideIface(e.target.value)}
                    placeholder="临时指定网卡（留空自动识别）"
                    className="input-field px-3 py-2 text-xs font-mono"
                  />
                  <input
                    value={overrideLibssl}
                    onChange={(e) => setOverrideLibssl(e.target.value)}
                    placeholder="临时指定 libssl.so（留空默认 Conscrypt）"
                    className="input-field px-3 py-2 text-xs font-mono"
                  />
                </div>
              </div>
            ) : (
              <>
                <div className="grid grid-cols-2 gap-2">
                  <Toggle label="Keylog 提取" checked={agent.keylog_enabled} onChange={(v) => setAgent({ ...agent, keylog_enabled: v })} />
                  <Toggle label="明文 Hook" checked={agent.pcap_enabled} onChange={(v) => setAgent({ ...agent, pcap_enabled: v })} />
                  <Toggle label="Anti-Root" checked={agent.anti_root} onChange={(v) => setAgent({ ...agent, anti_root: v })} />
                  <Toggle label="SDK 调用栈归因" checked={agent.attribute_sdk} onChange={(v) => setAgent({ ...agent, attribute_sdk: v })} />
                  <Toggle label="Child Gating" checked={childGating} onChange={setChildGating} />
                  <Toggle label="tcpdump 全流量" checked={enableTcpdump} onChange={setEnableTcpdump} />
                  <Toggle label="堆内存扫描" checked={enableMemscan} onChange={setEnableMemscan} />
                  <Toggle label="Debug 输出" checked={agent.debug_output} onChange={(v) => setAgent({ ...agent, debug_output: v })} />
                </div>
                <input
                  value={alsoPackages}
                  onChange={(e) => setAlsoPackages(e.target.value)}
                  placeholder="关联委托包名（逗号分隔）"
                  className="input-field w-full px-3 py-2 text-xs font-mono"
                />
                {scripts.length > 0 && (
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
                )}
              </>
            )}
          </div>
        )}
      </div>

      {/* Primary CTA */}
      {!activeSession && (
        <button
          onClick={handleStart}
          disabled={busy || !selectedPkg}
          className="btn-emerald w-full py-3.5 text-sm flex items-center justify-center gap-2"
        >
          <Play className="w-4 h-4 fill-current" />
          {spawn ? '冷启动应用并开始 eBPF 抓包' : '立即开始无侵入热捕获'}
        </button>
      )}

      {/* Agent Console Logs */}
      {logs.length > 0 && (
        <div className="card p-3.5 space-y-2">
          <div className="text-xs font-semibold text-slate-300 flex items-center justify-between">
            <span className="flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-slate-400" /> 引擎实时日志
            </span>
            <span className="text-[10px] text-slate-500 font-mono">{logs.length} 行</span>
          </div>
          <div className="max-h-36 overflow-y-auto bg-canvas/85 border border-white/[0.06] rounded-xl p-2.5 text-[10px] font-mono space-y-1">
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
  <div className="rounded-xl bg-canvas/80 border border-white/[0.07] py-2 px-1">
    <div className={`text-sm font-bold tabular-nums ${accent || 'text-slate-100'}`}>{value}</div>
    <div className="text-[10px] text-slate-400 mt-0.5">{label}</div>
  </div>
);

const Toggle: React.FC<{ label: string; checked: boolean; onChange: (v: boolean) => void }> = ({
  label,
  checked,
  onChange,
}) => (
  <button
    onClick={() => onChange(!checked)}
    className={`w-full flex items-center justify-between px-3 py-2.5 rounded-xl border text-[11px] transition ${
      checked
        ? 'bg-sky-500/15 border-sky-400/45 text-sky-200'
        : 'bg-canvas/75 border-white/[0.07] text-slate-400'
    }`}
  >
    <span className="truncate text-left">{label}</span>
    <span
      className={`w-7 h-4 rounded-full relative shrink-0 ml-2 transition ${
        checked ? 'bg-sky-400' : 'bg-slate-700'
      }`}
    >
      <span
        className={`absolute top-0.5 w-3 h-3 rounded-full bg-white shadow transition-all ${
          checked ? 'left-3.5' : 'left-0.5'
        }`}
      />
    </span>
  </button>
);
