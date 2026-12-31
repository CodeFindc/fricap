import React, { useMemo, useState } from 'react';
import {
  Download,
  Trash2,
  FolderOpen,
  FileArchive,
  ShieldAlert,
  KeyRound,
  Package,
  Loader2,
  CheckCircle2,
  Square,
  Search,
  Pencil,
  Check,
  Clock,
  X,
} from 'lucide-react';
import { ExportResult, SessionMeta } from '../types';
import { apiRequest, isKernelSU, ksuToast } from '../bridge/client';
import { formatBytes, formatDuration, formatTimeShort } from '../presets';

interface Props {
  sessions: SessionMeta[];
  activeSessionId: string | null;
  runningSessionId: string | null;
  onSelectSession: (id: string) => void;
  onStopCapture: () => Promise<void>;
  onRefresh: () => void;
}

export const SessionsPage: React.FC<Props> = ({
  sessions,
  activeSessionId,
  runningSessionId,
  onSelectSession,
  onStopCapture,
  onRefresh,
}) => {
  const [query, setQuery] = useState('');
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [lastExport, setLastExport] = useState<ExportResult | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState('');
  const [editNote, setEditNote] = useState('');

  const [sort, setSort] = useState('time');
  const [scope, setScope] = useState('全部');
  const filteredSessions = useMemo(() => {
    const q = query.trim().toLowerCase();
    return sessions.filter((s) =>
      (scope === '全部' || (scope === '有告警' && s.finding_count > 0) ||
       (scope === '异常' && s.state === 'failed') || (scope === '有备注' && !!s.note?.trim())) &&
      `${s.name} ${s.package} ${s.note} ${s.id} ${s.preset}`.toLowerCase().includes(q),
    ).sort((a,b) => (sort === 'disk' ? b.disk_bytes-a.disk_bytes :
      sort === 'count' ? b.flow_count-a.flow_count : 0) || b.started_at-a.started_at);
  }, [sessions, query, sort, scope]);

  const handleExport = async (id: string, format: string) => {
    const key = `${id}:${format}`;
    setBusyKey(key);
    try {
      if (isKernelSU()) {
        const res = await apiRequest<ExportResult>('POST', `/api/sessions/${id}/export`, {
          format,
          include_bodies: true,
        });
        setLastExport(res);
        ksuToast(`已导出（${res.file_count} 个文件）：${res.path}`);
      } else {
        window.open(`/api/sessions/${id}/download/${format}`, '_blank');
      }
    } catch (e) {
      ksuToast(`导出失败: ${e}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleExportAllSessions = async () => {
    setBusyKey('__all__');
    try {
      if (isKernelSU()) {
        const res = await apiRequest<ExportResult>('POST', '/api/sessions/export-all', {});
        setLastExport(res);
        ksuToast(`已打包导出全部会话（${res.file_count} 个文件）：${res.path}`);
      } else {
        window.open('/api/sessions/download-all', '_blank');
      }
    } catch (e) {
      ksuToast(`打包导出失败: ${e}`);
    } finally {
      setBusyKey(null);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await apiRequest('DELETE', `/api/sessions/${id}`);
      ksuToast('已删除会话');
      onRefresh();
    } catch (e) {
      ksuToast(`删除失败: ${e}`);
    }
  };

  const startEdit = (s: SessionMeta) => {
    setEditingId(s.id);
    setEditName(s.name);
    setEditNote(s.note || '');
  };

  const saveEdit = async (id: string) => {
    try {
      await apiRequest('PATCH', `/api/sessions/${id}`, {
        name: editName.trim() || undefined,
        note: editNote.trim(),
      });
      setEditingId(null);
      ksuToast('已更新会话名称与备注');
      onRefresh();
    } catch (e) {
      ksuToast(`保存失败: ${e}`);
    }
  };

  return (
    <div className="space-y-3 pb-4">
      <div className="flex items-center justify-between gap-2 text-xs text-slate-400">
        <span className="text-sm font-semibold text-slate-100">会话 {filteredSessions.length} / {sessions.length}</span>
        {sessions.length > 0 && (
          <button
            onClick={handleExportAllSessions}
            disabled={busyKey !== null}
            className="px-3 py-1.5 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-300 text-[11px] font-semibold flex items-center gap-1.5 shrink-0 transition"
          >
            {busyKey === '__all__' ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Package className="w-3.5 h-3.5" />
            )}
            全部导出 ZIP
          </button>
        )}
      </div>

      {sessions.length > 0 && (
        <div className="relative flex gap-2">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="搜索会话"
            placeholder="名称、包名或备注"
            className="input-field min-w-0 flex-1 pl-9 pr-8 py-2 text-xs"
          />
          {query && (
            <button aria-label="清空搜索" onClick={() => setQuery('')} className="absolute right-28 top-2.5 text-slate-500">
              <X className="w-4 h-4" />
            </button>
          )}
          <select aria-label="会话排序" className="input-field w-24 p-2 text-xs" value={sort} onChange={e => setSort(e.target.value)}>
            <option value="time">最新优先</option><option value="disk">占用最大</option><option value="count">记录最多</option>
          </select>
        </div>
      )}

      {lastExport && (
        <div className="card p-3.5 border-emerald-400/40 bg-emerald-950/35 space-y-1.5 text-[11px] animate-fade-in">
          <div className="flex items-start justify-between gap-2">
            <div className="font-semibold text-emerald-300 flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              导出成功（{lastExport.file_count} 个文件 · {formatBytes(lastExport.size_bytes)}）
            </div>
            <button onClick={() => setLastExport(null)} className="text-emerald-300 hover:text-white">
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="font-mono text-[10px] text-emerald-200 break-all bg-canvas/75 rounded-lg px-2.5 py-1.5 border border-white/[0.06]">
            {lastExport.path}
          </div>
          {lastExport.files && lastExport.files.length > 1 && (
            <div className="text-[10px] text-slate-400 break-all">
              包含：{lastExport.files.slice(0, 12).join(', ')}
              {lastExport.files.length > 12 ? ` 等共 ${lastExport.files.length} 个文件` : ''}
            </div>
          )}
        </div>
      )}

      {!!sessions.length && <div className="flex gap-2 items-center flex-wrap text-xs">
        {['全部','有告警','异常','有备注'].map(label =>
          <button key={label} onClick={() => setScope(label)} aria-pressed={scope === label}
            className={`rounded-lg px-3 py-2 ${scope === label ? 'bg-sky-400/15 text-sky-300' : 'bg-surface text-slate-300'}`}>{label}</button>)}
      </div>}
      <div className="grid gap-3 lg:grid-cols-2 items-start">
      {filteredSessions.map((s) => {
        const selected = s.id === activeSessionId;
        const isLiveRunning = s.state === 'running' && s.id === runningSessionId;
        const isEditing = editingId === s.id;
        const allBusy = busyKey === `${s.id}:all`;
        return (
          <div
            key={s.id}
            className={`card p-4 space-y-3 transition ${
              selected ? 'border-sky-400/55 bg-sky-950/20' : ''
            }`}
          >
            {isEditing ? (
              <div className="space-y-2 animate-fade-in">
                <input
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  placeholder="会话名称"
                  className="input-field w-full px-3 py-1.5 text-xs font-medium"
                />
                <input
                  value={editNote}
                  onChange={(e) => setEditNote(e.target.value)}
                  placeholder="备注说明（如：登录风控 / 微信分身测试）"
                  className="input-field w-full px-3 py-1.5 text-xs"
                />
                <div className="flex justify-end gap-2">
                  <button onClick={() => setEditingId(null)} className="btn-ghost px-3 py-1 text-[11px]">
                    取消
                  </button>
                  <button
                    onClick={() => saveEdit(s.id)}
                    className="btn-primary px-3 py-1 text-[11px] flex items-center gap-1"
                  >
                    <Check className="w-3 h-3" /> 保存
                  </button>
                </div>
              </div>
            ) : (
              <div className="flex items-start justify-between gap-2">
                <button onClick={() => onSelectSession(s.id)} className="text-left min-w-0 flex-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-sm font-semibold truncate">{s.name}</span>
                    {isLiveRunning && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/35">
                        运行中
                      </span>
                    )}
                    {s.state === 'failed' && (
                      <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/35">
                        异常中断
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 truncate mt-0.5">
                    {s.package} · {formatTimeShort(s.started_at)}
                    {s.ended_at ? ` · ${formatDuration(s.started_at, s.ended_at)}` : ''}
                  </div>
                  {s.note && (
                    <div className="text-[11px] text-slate-400 mt-1 flex items-center gap-1">
                      <Clock className="w-3 h-3 text-slate-500 shrink-0" />
                      <span className="truncate">{s.note}</span>
                    </div>
                  )}
                </button>
                <div className="flex items-center gap-1.5 shrink-0">
                  {!isLiveRunning && (
                    <button
                      onClick={() => startEdit(s)}
                      title="编辑名称与备注"
                      className="p-2 rounded-xl bg-elevated/85 text-slate-400 hover:text-sky-300 transition"
                    >
                      <Pencil className="w-3.5 h-3.5" />
                    </button>
                  )}
                  {isLiveRunning ? (
                    <button
                      onClick={async () => {
                        setBusyKey(`${s.id}:stop`);
                        try {
                          await onStopCapture();
                        } catch (e) {
                          ksuToast(`停止失败: ${e}`);
                        } finally {
                          setBusyKey(null);
                        }
                      }}
                      disabled={busyKey !== null}
                      className="px-2.5 py-1.5 rounded-xl bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-300 text-[11px] font-semibold flex items-center gap-1"
                    >
                      <Square className="w-3 h-3 fill-current" /> 停止
                    </button>
                  ) : (
                    <button
                      aria-label={'删除会话 ' + s.name}
                      onClick={() => handleDelete(s.id)}
                      className="p-2 rounded-xl bg-elevated/85 text-slate-400 hover:text-rose-400 transition"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>
              </div>
            )}

            <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400 tabular-nums">
              <span className="flex items-center gap-1"><FileArchive className="w-3.5 h-3.5 text-sky-400" /> {s.flow_count} Flows</span>
              <span className="flex items-center gap-1"><KeyRound className="w-3.5 h-3.5 text-emerald-400" /> {s.key_count} Keys</span>
              <span className="flex items-center gap-1"><ShieldAlert className="w-3.5 h-3.5 text-amber-400" /> {s.finding_count} 告警</span>
              <span className="ml-auto font-mono text-slate-500">{formatBytes(s.disk_bytes || s.total_bytes)}</span>
            </div>

            <div className="flex gap-2 flex-wrap items-center">
              <button
                onClick={() => onSelectSession(s.id)}
                className="btn-primary px-3 py-1.5 text-[11px] flex items-center gap-1 shrink-0"
              >
                <FolderOpen className="w-3.5 h-3.5" /> 查看流量
              </button>
              <button
                onClick={() => handleExport(s.id, 'all')}
                disabled={busyKey !== null}
                className="px-3 py-1.5 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-300 text-[11px] font-semibold flex items-center gap-1 shrink-0 transition"
              >
                {allBusy ? (
                  <Loader2 className="w-3 h-3 animate-spin" />
                ) : (
                  <Package className="w-3 h-3" />
                )}
                导出 ZIP
              </button>
              <details className="session-formats text-xs">
                <summary className="cursor-pointer text-slate-300 py-3">更多格式</summary>
                <div className="flex flex-wrap gap-2">
              {[
                { fmt: 'json', label: 'JSON 全量' },
                { fmt: 'har', label: 'HAR' },
                { fmt: 'pcapng', label: 'PCAPNG(自解密)' },
                { fmt: 'curl', label: 'cURL 脚本' },
                { fmt: 'keylog', label: 'keys.log' },
                { fmt: 'md', label: 'MD 报告' },
                { fmt: 'tap', label: '.tap' },
              ].map((ex) => {
                const isThisBusy = busyKey === `${s.id}:${ex.fmt}`;
                return (
                  <button
                    key={ex.fmt}
                    onClick={() => handleExport(s.id, ex.fmt)}
                    disabled={busyKey !== null}
                    className="btn-ghost px-2.5 py-1.5 text-[11px] flex items-center gap-1 shrink-0"
                  >
                    {isThisBusy ? (
                      <Loader2 className="w-3 h-3 animate-spin" />
                    ) : (
                      <Download className="w-3 h-3" />
                    )}{' '}
                    {ex.label}
                  </button>
                );
              })}
                </div>
              </details>
            </div>
          </div>
        );
      })}

      </div>
      {filteredSessions.length === 0 && (
        <div className="card p-8 text-center text-xs text-slate-400">
          {sessions.length === 0 ? '暂无已保存会话' : <>没有匹配的会话 <button className="text-sky-300 p-2" onClick={() => {setQuery(''); setScope('全部');}}>清除筛选</button></>}
        </div>
      )}
    </div>
  );
};
