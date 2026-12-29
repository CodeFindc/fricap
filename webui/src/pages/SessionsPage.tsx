import React from 'react';
import { Download, Trash2, FolderOpen, FileArchive, ShieldAlert, KeyRound } from 'lucide-react';
import { SessionMeta } from '../types';
import { apiRequest, isKernelSU, ksuToast } from '../bridge/client';
import { formatBytes } from '../presets';

interface Props {
  sessions: SessionMeta[];
  activeSessionId: string | null;
  onSelectSession: (id: string) => void;
  onRefresh: () => void;
}

export const SessionsPage: React.FC<Props> = ({
  sessions,
  activeSessionId,
  onSelectSession,
  onRefresh,
}) => {
  const handleExport = async (id: string, format: string) => {
    try {
      if (isKernelSU()) {
        if (format === 'keylog' || format === 'pcapng' || format === 'har') {
          const ok = window.confirm(
            `安全提示：${format.toUpperCase()} 文件可能包含 TLS 解密密钥或认证令牌。导出到共享目录 /sdcard/Download/friCap/ 后，手机上拥有存储权限的其他应用也可读取。\n\n确认继续导出吗？`,
          );
          if (!ok) return;
        }
        const res = await apiRequest<{ path: string }>('POST', `/api/sessions/${id}/export`, {
          format,
          include_bodies: true,
        });
        ksuToast(`已导出到：${res.path}`);
      } else {
        window.open(`/api/sessions/${id}/download/${format}`, '_blank');
      }
    } catch (e) {
      ksuToast(`导出失败: ${e}`);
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

  return (
    <div className="space-y-3 pb-6">
      <div className="flex items-center justify-between text-xs text-slate-400">
        <span>持久化历史会话（/data/adb/fricap/sessions）</span>
        <span>{sessions.length} 条</span>
      </div>

      {sessions.map((s) => {
        const selected = s.id === activeSessionId;
        return (
          <div
            key={s.id}
            className={`card p-4 space-y-3 ${selected ? 'border-sky-500/60 bg-sky-950/15' : ''}`}
          >
            <div className="flex items-start justify-between gap-2">
              <button onClick={() => onSelectSession(s.id)} className="text-left min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold truncate">{s.name}</span>
                  {s.state === 'running' && (
                    <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300">
                      运行中
                    </span>
                  )}
                </div>
                <div className="text-[11px] font-mono text-slate-400 truncate">{s.package} · {s.id}</div>
                {s.note && <div className="text-[11px] text-slate-500 mt-1">{s.note}</div>}
              </button>
              {s.state !== 'running' && (
                <button
                  onClick={() => handleDelete(s.id)}
                  className="p-2 rounded-xl bg-elevated text-slate-400 hover:text-rose-400 shrink-0"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              )}
            </div>

            <div className="flex items-center gap-3 text-[11px] text-slate-400">
              <span className="flex items-center gap-1"><FileArchive className="w-3.5 h-3.5 text-sky-400" /> {s.flow_count} Flows</span>
              <span className="flex items-center gap-1"><KeyRound className="w-3.5 h-3.5 text-emerald-400" /> {s.key_count} Keys</span>
              <span className="flex items-center gap-1"><ShieldAlert className="w-3.5 h-3.5 text-amber-400" /> {s.finding_count} 告警</span>
              <span className="ml-auto font-mono">{formatBytes(s.disk_bytes || s.total_bytes)}</span>
            </div>

            <div className="flex gap-1.5 overflow-x-auto no-scrollbar">
              <button
                onClick={() => onSelectSession(s.id)}
                className="btn-primary px-3 py-1.5 text-[11px] flex items-center gap-1 shrink-0"
              >
                <FolderOpen className="w-3.5 h-3.5" /> 打开分析
              </button>
              {[
                { fmt: 'pcapng', label: 'PCAPNG(自解密)' },
                { fmt: 'tap', label: '.tap (friTap)' },
                { fmt: 'har', label: 'HAR' },
                { fmt: 'keylog', label: 'keys.log' },
                { fmt: 'md', label: 'MD 报告' },
              ].map((ex) => (
                <button
                  key={ex.fmt}
                  onClick={() => handleExport(s.id, ex.fmt)}
                  className="btn-ghost px-2.5 py-1.5 text-[11px] flex items-center gap-1 shrink-0"
                >
                  <Download className="w-3 h-3" /> {ex.label}
                </button>
              ))}
            </div>
          </div>
        );
      })}

      {sessions.length === 0 && (
        <div className="card p-8 text-center text-xs text-slate-400">暂无已保存会话</div>
      )}
    </div>
  );
};
