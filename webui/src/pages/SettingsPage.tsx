import React, { useState } from 'react';
import { Server, Shield, FileCode, Save, Trash2, Copy, CheckCircle2 } from 'lucide-react';
import { AppSettings, CustomScript } from '../types';
import { apiRequest, ksuToast } from '../bridge/client';

interface Props {
  health: Record<string, unknown> | null;
  settings: AppSettings | null;
  scripts: CustomScript[];
  onSaveSettings: (s: AppSettings) => Promise<void>;
  onRefreshScripts: () => void;
}

export const SettingsPage: React.FC<Props> = ({
  health,
  settings,
  scripts,
  onSaveSettings,
  onRefreshScripts,
}) => {
  const [local, setLocal] = useState<AppSettings | null>(settings);
  const [scriptName, setScriptName] = useState('custom_hook.js');
  const [scriptContent, setScriptContent] = useState(
    '// 在 friTap Hook 安装之前执行的自定义前置 Frida 脚本\nconsole.log("[friCap] custom script loaded");\n',
  );

  if (!local) return null;

  const adbCmd = 'adb forward tcp:8899 localfilesystem:/data/adb/fricap/run/fricapd.sock';

  const handleSave = async () => {
    try {
      await onSaveSettings(local);
      ksuToast('设置已保存');
    } catch (e) {
      ksuToast(`保存失败: ${e}`);
    }
  };

  const handleSaveScript = async () => {
    try {
      await apiRequest('POST', '/api/scripts', { name: scriptName, content: scriptContent });
      ksuToast(`已保存脚本 ${scriptName}`);
      onRefreshScripts();
    } catch (e) {
      ksuToast(`保存脚本失败: ${e}`);
    }
  };

  const handleDeleteScript = async (name: string) => {
    try {
      await apiRequest('DELETE', `/api/scripts/${encodeURIComponent(name)}`);
      onRefreshScripts();
    } catch (e) {
      ksuToast(`删除失败: ${e}`);
    }
  };

  return (
    <div className="space-y-4 pb-6 text-xs">
      {/* Engine health */}
      <div className="card p-4 space-y-2">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400" /> 引擎自检状态
        </h3>
        <div className="grid grid-cols-2 gap-2 text-[11px]">
          <InfoRow label="friCap 版本" value={String(health?.version || '-')} />
          <InfoRow label="Agent ABI" value={`v${health?.agent_abi || 3}`} />
          <InfoRow label="注入后端" value={String(health?.backend || '-')} />
          <InfoRow label="SELinux" value={String(health?.selinux || '-')} />
          <InfoRow label="SDK 指纹" value={`${health?.sdk_signatures || 0} 条`} />
          <InfoRow label="Tracker 库" value={`${health?.trackers || 0} 条`} />
        </div>
      </div>

      {/* Frida Device Mode */}
      <div className="card p-4 space-y-3">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Server className="w-4 h-4 text-sky-400" /> Frida 注入模式
        </h3>
        <div className="grid grid-cols-2 gap-2">
          <button
            onClick={() => setLocal({ ...local, device_mode: { mode: 'local' } })}
            className={`p-3 rounded-xl border text-left ${
              local.device_mode.mode === 'local'
                ? 'bg-sky-500/15 border-sky-500/50 text-sky-200'
                : 'bg-canvas border-border text-slate-400'
            }`}
          >
            <div className="font-semibold">内置 Local 直连</div>
            <div className="text-[10px] opacity-80 mt-0.5">免 frida-server，零 TCP 端口</div>
          </button>
          <button
            onClick={() =>
              setLocal({
                ...local,
                device_mode: { mode: 'remote', address: local.device_mode.address || '127.0.0.1:27042' },
              })
            }
            className={`p-3 rounded-xl border text-left ${
              local.device_mode.mode === 'remote'
                ? 'bg-sky-500/15 border-sky-500/50 text-sky-200'
                : 'bg-canvas border-border text-slate-400'
            }`}
          >
            <div className="font-semibold">外部 Remote 服务</div>
            <div className="text-[10px] opacity-80 mt-0.5">适配 Florida / 自定义端口</div>
          </button>
        </div>

        {local.device_mode.mode === 'remote' && (
          <input
            value={local.device_mode.address || ''}
            onChange={(e) =>
              setLocal({
                ...local,
                device_mode: { ...local.device_mode, mode: 'remote', address: e.target.value },
              })
            }
            placeholder="127.0.0.1:27042"
            className="w-full bg-canvas border border-border rounded-xl px-3 py-2 font-mono"
          />
        )}

        <div className="flex items-center justify-between pt-1">
          <span className="text-slate-300">后台通知栏显示实时抓包计数</span>
          <input
            type="checkbox"
            checked={local.enable_notifications}
            onChange={(e) => setLocal({ ...local, enable_notifications: e.target.checked })}
            className="accent-sky-500 w-4 h-4"
          />
        </div>

        <button onClick={handleSave} className="btn-primary w-full py-2.5 flex items-center justify-center gap-1.5">
          <Save className="w-3.5 h-3.5" /> 保存引擎设置
        </button>
      </div>

      {/* PC Collab */}
      <div className="card p-4 space-y-2">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Shield className="w-4 h-4 text-emerald-400" /> PC 大屏无端口协同
        </h3>
        <p className="text-[11px] text-slate-400">
          手机端默认仅监听 0600 Root Unix Socket。连接电脑后执行以下命令即可映射协同：
        </p>
        <div className="bg-canvas border border-border rounded-xl p-2.5 font-mono text-[10px] text-sky-300 break-all">
          {adbCmd}
        </div>
        <button
          onClick={() => {
            navigator.clipboard?.writeText(adbCmd);
            ksuToast('已复制 adb forward 命令');
          }}
          className="btn-ghost px-3 py-2 text-[11px] flex items-center gap-1.5"
        >
          <Copy className="w-3.5 h-3.5" /> 复制命令
        </button>
      </div>

      {/* Custom Pre-Hook Scripts */}
      <div className="card p-4 space-y-3">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <FileCode className="w-4 h-4 text-amber-400" /> 自定义前置 Hook 脚本
        </h3>
        <div className="space-y-1.5">
          {scripts.map((sc) => (
            <div key={sc.name} className="flex items-center justify-between bg-canvas border border-border rounded-xl px-3 py-2">
              <button
                onClick={() => {
                  setScriptName(sc.name);
                  setScriptContent(sc.content);
                }}
                className="text-left font-mono text-sky-300 truncate flex-1"
              >
                {sc.name} <span className="text-slate-500">({sc.size} B)</span>
              </button>
              <button onClick={() => handleDeleteScript(sc.name)} className="text-slate-500 hover:text-rose-400 ml-2">
                <Trash2 className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
        <input
          value={scriptName}
          onChange={(e) => setScriptName(e.target.value)}
          className="w-full bg-canvas border border-border rounded-xl px-3 py-2 font-mono"
          placeholder="my_hook.js"
        />
        <textarea
          value={scriptContent}
          onChange={(e) => setScriptContent(e.target.value)}
          rows={5}
          className="w-full bg-canvas border border-border rounded-xl p-2.5 font-mono text-[11px]"
        />
        <button onClick={handleSaveScript} className="btn-ghost w-full py-2 font-medium">
          保存自定义脚本
        </button>
      </div>
    </div>
  );
};

const InfoRow: React.FC<{ label: string; value: string }> = ({ label, value }) => (
  <div className="bg-canvas border border-border rounded-xl px-3 py-2">
    <div className="text-[10px] text-slate-500">{label}</div>
    <div className="font-mono text-slate-200 truncate">{value}</div>
  </div>
);
