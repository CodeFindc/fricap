import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Radio, Activity, ScanSearch, FolderArchive, Settings, ShieldCheck } from 'lucide-react';
import {
  apiRequest,
  isKernelSU,
  ksuFullScreen,
  ksuToast,
  listInstalledPackages,
  subscribeEvents,
} from './bridge/client';
import {
  AppSettings,
  CaptureSessionOptions,
  CustomScript,
  FlowSummary,
  PackageInfo,
  ProbeReport,
  SessionMeta,
} from './types';
import { CapturePage } from './pages/CapturePage';
import { FlowsPage } from './pages/FlowsPage';
import { AnalyzePage } from './pages/AnalyzePage';
import { SessionsPage } from './pages/SessionsPage';
import { SettingsPage } from './pages/SettingsPage';

type Tab = 'capture' | 'flows' | 'analyze' | 'sessions' | 'settings';

export default function App() {
  const [tab, setTab] = useState<Tab>('capture');
  const [retrying, setRetrying] = useState(false);
  React.useLayoutEffect(() => { window.scrollTo(0, 0); }, [tab]);
  const [health, setHealth] = useState<Record<string, unknown> | null>(null);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [packages, setPackages] = useState<PackageInfo[]>([]);
  const [sessions, setSessions] = useState<SessionMeta[]>([]);
  const [activeSession, setActiveSession] = useState<SessionMeta | null>(null);
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const [flows, setFlows] = useState<FlowSummary[]>([]);
  const [logs, setLogs] = useState<Array<{ level: string; text: string }>>([]);
  const [scripts, setScripts] = useState<CustomScript[]>([]);
  const [canarySeed, setCanarySeed] = useState('');
  const [jumpFlowRef, setJumpFlowRef] = useState<{ ref: string; nonce: number } | null>(null);
  const [connError, setConnError] = useState<string | null>(null);
  const [captureError, setCaptureError] = useState<string | null>(null);
  const selectedSessionRef = useRef<string | null>(null);
  selectedSessionRef.current = selectedSessionId;
  const tabRef = useRef<Tab>(tab);
  tabRef.current = tab;
  const lastPolledFlowCountRef = useRef<number>(-1);

  // Throttle high-frequency live flow updates into 120 ms batches to keep WebView smooth
  const pendingFlowsRef = useRef<Map<string, FlowSummary>>(new Map());
  const flushTimerRef = useRef<number | null>(null);

  const loadFlows = useCallback(async (sid: string) => {
    try {
      const res = await apiRequest<{ flows: FlowSummary[] }>('GET', `/api/sessions/${sid}/flows?limit=500`);
      setFlows(res.flows || []);
    } catch {
      setFlows([]);
    }
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [h, st, ss, sc, cs] = await Promise.all([
        apiRequest<Record<string, unknown>>('GET', '/api/health'),
        apiRequest<AppSettings>('GET', '/api/settings'),
        apiRequest<{ sessions: SessionMeta[] }>('GET', '/api/sessions'),
        apiRequest<{ scripts: CustomScript[] }>('GET', '/api/scripts'),
        apiRequest<{ running: boolean; session: SessionMeta | null; logs: Array<{ level: string; text: string }> }>(
          'GET',
          '/api/capture/status',
        ),
      ]);
      setConnError(null);
      setHealth(h);
      setSettings(st);
      setSessions(ss.sessions || []);
      setScripts(sc.scripts || []);
      setActiveSession(cs.running ? cs.session : null);
      if (cs.logs?.length) setLogs(cs.logs);

      const activeId = cs.running && cs.session ? cs.session.id : null;
      const targetId = activeId || selectedSessionRef.current || ss.sessions?.[0]?.id || null;
      if (targetId) {
        setSelectedSessionId(targetId);
        loadFlows(targetId);
      }
    } catch (e) {
      setConnError(String(e));
    }
  }, [loadFlows]);

  const refreshPackages = useCallback(async () => {
    try {
      const pkgs = await listInstalledPackages();
      setPackages(pkgs);
    } catch {
      /* ignore */
    }
  }, []);

  useEffect(() => {
    ksuFullScreen(true);
    refreshAll();
    refreshPackages();

    const flushPendingFlows = () => {
      flushTimerRef.current = null;
      const batch = pendingFlowsRef.current;
      if (batch.size === 0) return;
      const items = Array.from(batch.values());
      batch.clear();
      setFlows((prev) => {
        const map = new Map<string, FlowSummary>();
        for (const f of prev) map.set(f.flow_id, f);
        for (const f of items) map.set(f.flow_id, f);
        const merged = Array.from(map.values());
        merged.sort((a, b) => b.started - a.started);
        return merged.slice(0, 800);
      });
    };

    const unsub = subscribeEvents((ev) => {
      if (ev.event === 'status') {
        const meta = ev.data as SessionMeta;
        setActiveSession(meta);
        setSelectedSessionId(meta.id);
      } else if (ev.event === 'flow') {
        const summary = ev.data as FlowSummary;
        pendingFlowsRef.current.set(summary.flow_id, summary);
        if (flushTimerRef.current === null) {
          flushTimerRef.current = window.setTimeout(flushPendingFlows, 120);
        }
      } else if (ev.event === 'console') {
        const log = ev.data as { level: string; text: string };
        setLogs((prev) => [...prev.slice(-80), log]);
        if (log.level === 'error') {
          setCaptureError(log.text);
          ksuToast(`抓包错误：${log.text}`);
        }
      } else if (ev.event === 'stopped') {
        const stopped = ev.data as { session_id?: string; reason?: string };
        setActiveSession(null);
        if (stopped?.reason === 'error') {
          ksuToast('抓包会话异常中断，请查看错误提示或会话记录');
        }
        refreshAll();
      }
    });

    return () => {
      if (flushTimerRef.current !== null) {
        window.clearTimeout(flushTimerRef.current);
        flushTimerRef.current = null;
      }
      unsub();
    };
  }, [refreshAll, refreshPackages]);

  // Reliable live polling while capturing + auto-refresh when returning from target app or opening Flows tab
  useEffect(() => {
    const syncLive = async () => {
      try {
        const cs = await apiRequest<{
          running: boolean;
          session: SessionMeta | null;
          logs: Array<{ level: string; text: string }>;
        }>('GET', '/api/capture/status');
        setActiveSession(cs.running ? cs.session : null);
        if (cs.logs?.length) setLogs(cs.logs);
        const sid = (cs.running && cs.session?.id) || selectedSessionRef.current;
        if (sid) {
          if (cs.running && cs.session?.id) {
            setSelectedSessionId(cs.session.id);
          }
          const nextCount = cs.session?.flow_count ?? -1;
          const countChanged = nextCount !== lastPolledFlowCountRef.current;
          if (tabRef.current === 'flows' && countChanged) {
            lastPolledFlowCountRef.current = nextCount;
            await loadFlows(sid);
          }
        }
      } catch {
        /* ignore transient poll error */
      }
    };

    const onVisible = () => {
      if (document.visibilityState === 'visible') {
        void refreshAll();
      }
    };
    document.addEventListener('visibilitychange', onVisible);
    window.addEventListener('focus', onVisible);

    let timer: number | null = null;
    if (activeSession?.state === 'running') {
      timer = window.setInterval(() => {
        if (document.visibilityState === 'visible') {
          void syncLive();
        }
      }, 2500);
    }

    return () => {
      document.removeEventListener('visibilitychange', onVisible);
      window.removeEventListener('focus', onVisible);
      if (timer !== null) window.clearInterval(timer);
    };
  }, [activeSession?.id, activeSession?.state, loadFlows, refreshAll]);

  useEffect(() => {
    if (tab === 'flows' && selectedSessionId) {
      void loadFlows(selectedSessionId);
    }
  }, [tab, selectedSessionId, loadFlows]);

  const handleStartCapture = async (opts: CaptureSessionOptions) => {
    setCaptureError(null);
    const res = await apiRequest<{ session: SessionMeta }>('POST', '/api/capture/start', opts);
    setActiveSession(res.session);
    setSelectedSessionId(res.session.id);
    setFlows([]);
    setLogs([]);
    ksuToast(`已启动抓包：${res.session.name}`);
  };

  const handleStopCapture = async () => {
    const res = await apiRequest<{ session: SessionMeta }>('POST', '/api/capture/stop', {});
    setActiveSession(null);
    setSelectedSessionId(res.session.id);
    await refreshAll();
    await loadFlows(res.session.id);
    ksuToast('已优雅停止并保存会话');
  };

  const handleMarkPhase = async (label: string) => {
    await apiRequest('POST', '/api/capture/phase', { label });
  };

  const handleProbe = async (pkg: string): Promise<ProbeReport> => {
    const res = await apiRequest<{ report: ProbeReport }>('POST', '/api/probe', { package: pkg });
    return res.report;
  };

  const handleSelectSession = async (id: string) => {
    setSelectedSessionId(id);
    await loadFlows(id);
    setTab('flows');
  };

  const handleJumpToFlow = (flowRef: string) => {
    if (!flowRef) return;
    setJumpFlowRef({ ref: flowRef, nonce: Date.now() });
    setTab('flows');
  };

  const handleSaveSettings = async (next: AppSettings) => {
    await apiRequest('PUT', '/api/settings', next);
    setSettings(next);
  };

  const selectedMeta =
    activeSession?.id === selectedSessionId
      ? activeSession
      : sessions.find((s) => s.id === selectedSessionId) || null;

  const isPureEbpf = !health?.frida_enabled || settings?.device_mode?.mode === 'ebpf';
  const highRiskCount = selectedMeta?.high_or_crit_count || 0;

  return (
    <div className="workspace min-h-screen flex flex-col text-slate-100 max-w-2xl mx-auto" data-page={tab}>
      {/* Top Frosted Glass Header */}
      <header className="sticky top-0 z-30 bg-canvas/80 backdrop-blur-xl border-b border-white/[0.06] px-4 pb-3 safe-top">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-9 h-9 rounded-2xl bg-gradient-to-br from-sky-400 via-cyan-400 to-emerald-400 flex items-center justify-center font-black text-slate-950 text-sm shadow-glowSky shrink-0">
              <Activity size={22} strokeWidth={2.5} />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className="text-[15px] font-bold tracking-tight">friCap</span>
                <span className="text-[9px] font-semibold px-1.5 py-0.5 rounded-md bg-emerald-500/15 text-emerald-300 border border-emerald-500/25 flex items-center gap-0.5">
                  <ShieldCheck className="w-2.5 h-2.5" />
                  {health ? (isPureEbpf ? '纯 eBPF' : '混合模式') : '—'}
                </span>
              </div>
              <div className="text-[10px] text-slate-400 leading-tight truncate mt-0.5">
                {isKernelSU() ? 'KernelSU' : '桌面预览'} · {{capture:'抓包台',flows:'流量',analyze:'智能分析',sessions:'会话',settings:'设置'}[tab]}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {connError ? (
              <button className="btn-ghost px-3 py-2 text-xs" disabled={retrying}
                onClick={async () => {
                  setRetrying(true);
                  try { await refreshAll(); } finally { setRetrying(false); }
                }}>{retrying ? '连接中…' : '重试连接'}</button>
            ) : activeSession ? (
              <button
                onClick={() => setTab('flows')}
                className="text-[10px] px-2.5 py-1 rounded-full bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/35 font-semibold flex items-center gap-1.5 tabular-nums transition"
              >
                <span className="relative flex h-2 w-2">
                  <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" />
                  <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-400" />
                </span>
                抓包中 · {activeSession.flow_count}
              </button>
            ) : (
              <span className="text-[10px] px-2.5 py-1 rounded-full bg-elevated/80 text-slate-400 border border-white/[0.07]">
                {health ? '待命' : '连接中'}
              </span>
            )}
          </div>
        </div>

        {connError && (
          <div className="mt-2.5 text-[11px] text-rose-200 bg-rose-500/15 border border-rose-500/30 rounded-xl px-3 py-2 animate-fade-in">
            <details><summary className="cursor-pointer">服务连接失败 · 查看详情</summary>
              <div className="max-h-24 overflow-auto break-all">{connError}</div>
            </details>
          </div>
        )}
        {captureError && (
          <div className="mt-2.5 flex items-center justify-between gap-2 text-[11px] text-amber-200 bg-amber-500/15 border border-amber-500/35 rounded-xl px-3 py-2 animate-fade-in">
            <span className="truncate">抓包提示：{captureError}</span>
            <button
              onClick={() => setCaptureError(null)}
              className="text-amber-300 hover:text-white shrink-0 font-semibold"
            >
              关闭
            </button>
          </div>
        )}
      </header>

      {/* Main Content */}
      <main className="flex-1 min-w-0 px-4 pt-4">
        {tab === 'capture' && (
          <CapturePage
            packages={packages}
            onRefreshPackages={refreshPackages}
            activeSession={activeSession}
            logs={logs}
            scripts={scripts}
            fridaEnabled={Boolean(health?.frida_enabled)}
            onStartCapture={handleStartCapture}
            onStopCapture={handleStopCapture}
            onMarkPhase={handleMarkPhase}
            onProbe={handleProbe}
            onGoToFlows={() => setTab('flows')}
            deviceMode={settings?.device_mode || { mode: 'ebpf', text_source: 'pcapng' }}
          />
        )}
        {tab === 'flows' && (
          <FlowsPage
            sessionId={selectedSessionId}
            sessionLabel={selectedMeta?.name || ''}
            flows={flows}
            jumpFlowRef={jumpFlowRef}
            onJumpToCanary={(val) => {
              setCanarySeed(val);
              setTab('analyze');
            }}
            onGoToCapture={() => setTab('capture')}
          />
        )}
        {tab === 'analyze' && (
          <AnalyzePage
            sessionId={selectedSessionId}
            sessions={sessions}
            initialCanary={canarySeed}
            defaultShowValues={Boolean(settings?.default_show_values)}
            onOpenFlow={handleJumpToFlow}
          />
        )}
        {tab === 'sessions' && (
          <SessionsPage
            sessions={sessions}
            activeSessionId={selectedSessionId}
            runningSessionId={activeSession?.state === 'running' ? activeSession.id : null}
            onSelectSession={handleSelectSession}
            onStopCapture={handleStopCapture}
            onRefresh={refreshAll}
          />
        )}
        {tab === 'settings' && (
          <SettingsPage
            health={health}
            settings={settings}
            scripts={scripts}
            onSaveSettings={handleSaveSettings}
            onRefreshScripts={refreshAll}
          />
        )}
      </main>

      {/* Floating Frosted Bottom Dock */}
      <nav aria-label="主导航" className="fixed bottom-0 left-0 right-0 z-30 px-3 pb-2 pointer-events-none safe-bottom">
        <div className="max-w-xl mx-auto pointer-events-auto bg-surface/90 backdrop-blur-xl border border-white/[0.09] rounded-2xl shadow-[0_12px_40px_rgba(0,0,0,0.65)] grid grid-cols-5 p-1.5">
          {[
            { id: 'capture', label: '抓包台', icon: Radio, badge: activeSession ? '●' : null, badgeColor: 'text-emerald-400' },
            {
              id: 'flows',
              label: '流量',
              icon: Activity,
              badge: flows.length > 0 ? (flows.length > 99 ? '99+' : String(flows.length)) : null,
              badgeColor: 'bg-sky-500/20 text-sky-300 border-sky-500/30',
            },
            {
              id: 'analyze',
              label: '智能分析',
              icon: ScanSearch,
              badge: highRiskCount > 0 ? String(highRiskCount) : null,
              badgeColor: 'bg-rose-500/20 text-rose-300 border-rose-500/30',
            },
            { id: 'sessions', label: '会话', icon: FolderArchive, badge: null, badgeColor: '' },
            { id: 'settings', label: '设置', icon: Settings, badge: null, badgeColor: '' },
          ].map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                aria-current={active ? 'page' : undefined}
                onClick={() => active ? window.scrollTo(0, 0) : setTab(item.id as Tab)}
                className={`relative flex flex-col items-center justify-center py-1.5 gap-0.5 rounded-xl transition-all ${
                  active
                    ? 'bg-sky-400/15 text-sky-300 shadow-[inset_0_1px_0_rgba(255,255,255,0.08)]'
                    : 'text-slate-500 hover:text-slate-300'
                }`}
              >
                <item.icon className={`w-[18px] h-[18px] transition-transform ${active ? 'scale-105' : ''}`} />
                <span className="text-[10px] font-medium">{item.label}</span>
                {item.badge && item.badge === '●' && (
                  <span className="absolute top-1 right-3.5 text-[8px] text-emerald-400 animate-pulse">●</span>
                )}
                {item.badge && item.badge !== '●' && (
                  <span
                    className={`absolute top-0.5 right-1.5 text-[8px] leading-none px-1 py-0.5 rounded-full border font-mono tabular-nums ${item.badgeColor}`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </nav>
    </div>
  );
}
