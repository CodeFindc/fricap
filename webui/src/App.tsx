import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Radio, Activity, ScanSearch, FolderArchive, Settings } from 'lucide-react';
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
  const [connError, setConnError] = useState<string | null>(null);
  const selectedSessionRef = useRef<string | null>(null);
  selectedSessionRef.current = selectedSessionId;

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

      if (!selectedSessionRef.current) {
        const defaultId = cs.session?.id || ss.sessions?.[0]?.id || null;
        if (defaultId) {
          setSelectedSessionId(defaultId);
          loadFlows(defaultId);
        }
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
      } else if (ev.event === 'stopped') {
        setActiveSession(null);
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

  const handleStartCapture = async (opts: CaptureSessionOptions) => {
    const res = await apiRequest<{ session: SessionMeta }>('POST', '/api/capture/start', opts);
    setActiveSession(res.session);
    setSelectedSessionId(res.session.id);
    setFlows([]);
    setLogs([]);
    ksuToast(`已启动抓包：${opts.target_package}`);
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

  const handleSaveSettings = async (next: AppSettings) => {
    await apiRequest('PUT', '/api/settings', next);
    setSettings(next);
  };

  const selectedMeta =
    activeSession?.id === selectedSessionId
      ? activeSession
      : sessions.find((s) => s.id === selectedSessionId) || null;

  return (
    <div className="min-h-screen flex flex-col bg-canvas text-slate-100 max-w-2xl mx-auto">
      {/* Top bar */}
      <header className="sticky top-0 z-30 bg-canvas/90 backdrop-blur border-b border-border px-4 pb-3 safe-top">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-xl bg-gradient-to-br from-sky-400 to-emerald-400 flex items-center justify-center font-black text-slate-950 text-sm shadow">
              fC
            </div>
            <div>
              <div className="text-sm font-bold leading-tight">friCap</div>
              <div className="text-[10px] text-slate-400 leading-tight">
                {isKernelSU() ? 'KernelSU · 零端口 UDS' : 'Preview / PC 协同模式'} · Rust Engine
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {activeSession ? (
              <span className="text-[10px] px-2.5 py-1 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-semibold">
                LIVE {activeSession.flow_count}
              </span>
            ) : (
              <span className="text-[10px] px-2.5 py-1 rounded-full bg-elevated text-slate-400 border border-border">
                就绪
              </span>
            )}
          </div>
        </div>
        {connError && (
          <div className="mt-2 text-[11px] text-rose-300 bg-rose-500/15 border border-rose-500/30 rounded-xl px-3 py-1.5">
            连接守护进程失败：{connError}
          </div>
        )}
      </header>

      {/* Main Content */}
      <main className="flex-1 px-4 pt-3 pb-24">
        {tab === 'capture' && (
          <CapturePage
            packages={packages}
            onRefreshPackages={refreshPackages}
            activeSession={activeSession}
            logs={logs}
            scripts={scripts}
            onStartCapture={handleStartCapture}
            onStopCapture={handleStopCapture}
            onMarkPhase={handleMarkPhase}
            onProbe={handleProbe}
            deviceMode={settings?.device_mode || { mode: 'local' }}
          />
        )}
        {tab === 'flows' && (
          <FlowsPage
            sessionId={selectedSessionId}
            sessionLabel={selectedMeta?.name || ''}
            flows={flows}
            onJumpToCanary={(val) => {
              setCanarySeed(val);
              setTab('analyze');
            }}
          />
        )}
        {tab === 'analyze' && (
          <AnalyzePage
            sessionId={selectedSessionId}
            sessions={sessions}
            initialCanary={canarySeed}
          />
        )}
        {tab === 'sessions' && (
          <SessionsPage
            sessions={sessions}
            activeSessionId={selectedSessionId}
            onSelectSession={handleSelectSession}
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

      {/* Bottom 5-tab mobile nav */}
      <nav className="fixed bottom-0 left-0 right-0 z-30 bg-surface/95 backdrop-blur border-t border-border safe-bottom">
        <div className="max-w-2xl mx-auto grid grid-cols-5 px-2 pt-1.5">
          {[
            { id: 'capture', label: '抓包台', icon: Radio },
            { id: 'flows', label: '流量流', icon: Activity },
            { id: 'analyze', label: '智能分析', icon: ScanSearch },
            { id: 'sessions', label: '会话', icon: FolderArchive },
            { id: 'settings', label: '设置', icon: Settings },
          ].map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setTab(item.id as Tab)}
                className={`flex flex-col items-center justify-center py-1.5 gap-0.5 rounded-xl transition ${
                  active ? 'text-sky-400' : 'text-slate-500'
                }`}
              >
                <item.icon className="w-5 h-5" />
                <span className="text-[10px] font-medium">{item.label}</span>
              </button>
            );
          })}
        </div>
      </nav>
    </div>
  );
}
