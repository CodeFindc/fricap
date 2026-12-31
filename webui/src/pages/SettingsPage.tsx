import React, { useEffect, useState } from 'react';
import { Server, Shield, FileCode, Save, Trash2, Copy, CheckCircle2, Sliders } from 'lucide-react';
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
  useEffect(() => {
    setLocal(settings);
  }, [settings]);
  const [scriptName, setScriptName] = useState('custom_hook.js');
  const [scriptContent, setScriptContent] = useState(
    '// 自定义前置 Frida 脚本\nconsole.log("[friCap] custom script loaded");\n',
  );

  if (!local) return null;

  const adbCmd = 'adb forward tcp:8899 localfilesystem:/data/adb/fricap/run/fricapd.sock';
  const ebpfReady = Boolean(health?.has_ecapture && health?.has_ebpf_uprobe);

  const handleSave = async () => {
    try {
      await onSaveSettings(local);
      ksuToast('设置已保存并生效');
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
    <div className="space-y-4 pb-4 text-xs">
      {/* Engine health */}
      <div className="card p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400" /> 引擎自检与环境状态
          </h3>
          <span className="text-[10px] font-mono text-slate-400">v{String(health?.version || '-')}</span>
        </div>
        <div className="grid grid-cols-2 gap-2 text-[11px]">
          <InfoRow
            label="抓包引擎"
            value={health?.frida_enabled ? String(health?.backend || '-') : '纯 eBPF (无 Frida)'}
            good={!health?.frida_enabled}
          />
          <InfoRow
            label="eBPF uprobe"
            value={ebpfReady ? '已就绪 (eCapture)' : '不可用'}
            good={ebpfReady}
          />
          <InfoRow
            label="SELinux 状态"
            value={
              health?.frida_enabled
                ? String(health?.selinux || '-')
                : `${String(health?.selinux || '-')} · 零修改`
            }
            good
          />
          <InfoRow
            label="tcpdump 全流"
            value={health?.has_tcpdump ? '已内置' : '未检测到'}
            good={Boolean(health?.has_tcpdump)}
          />
          <InfoRow label="SDK 指纹库" value={`${health?.sdk_signatures || 0} 条`} />
          <InfoRow label="Tracker 规则" value={`${health?.trackers || 0} 条`} />
        </div>
      </div>

      {/* Capture Engine Mode */}
      <div className="card p-4 space-y-3">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Server className="w-4 h-4 text-sky-400" /> 捕获引擎默认参数
        </h3>
        <div className="p-3.5 rounded-xl border bg-gradient-to-r from-emerald-500/15 to-teal-500/10 border-emerald-400/40 text-emerald-200">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold">eBPF 无侵入引擎 (eCapture)</span>
            <span className="text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-400/35">
              零 Frida · 零 SELinux 修改
            </span>
          </div>
          <div className="text-[10px] text-emerald-200/80 mt-1 leading-relaxed">
            内核态 uprobe 旁观捕获 TLS 明文与主密钥，无 ptrace、无代码注入、免装系统证书，游戏环境安全并免疫加壳反调试。
          </div>
        </div>

        <div className="space-y-2 pt-1">
          <label className="text-[11px] text-slate-400 block">默认 eBPF 捕获模式</label>
          <select
            value={local.device_mode.text_source || 'pcapng'}
            onChange={(e) =>
              setLocal({
                ...local,
                device_mode: {
                  ...local.device_mode,
                  mode: 'ebpf',
                  text_source: e.target.value as 'pcapng' | 'hook',
                },
              })
            }
            className="input-field w-full px-3 py-2 text-xs"
          >
            <option value="pcapng">pcapng 模式（完整五元组 + 密钥 + 流解密，推荐）</option>
            <option value="hook">hook 模式（纯函数明文，不挂网卡 TC，零网络干扰）</option>
          </select>
          <input
            value={local.device_mode.interface || ''}
            onChange={(e) =>
              setLocal({
                ...local,
                device_mode: { ...local.device_mode, mode: 'ebpf', interface: e.target.value },
              })
            }
            placeholder="默认出口网卡（留空自动识别，如 rmnet_data1 / wlan0 / tun0）"
            className="input-field w-full px-3 py-2 font-mono text-xs"
          />
          <input
            value={local.device_mode.libssl || ''}
            onChange={(e) =>
              setLocal({
                ...local,
                device_mode: { ...local.device_mode, mode: 'ebpf', libssl: e.target.value },
              })
            }
            placeholder="默认 libssl.so 路径（留空自动使用 Conscrypt APEX）"
            className="input-field w-full px-3 py-2 font-mono text-xs"
          />
        </div>
      </div>

      {/* Analysis & Storage Preferences */}
      <div className="card p-4 space-y-3">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Sliders className="w-4 h-4 text-violet-400" /> 分析与存储偏好
        </h3>

        <div className="grid grid-cols-2 gap-2.5">
          <div className="space-y-1">
            <label className="text-[10px] text-slate-400">单会话内存最大流数</label>
            <input
              type="number"
              min={200}
              max={20000}
              step={200}
              value={local.max_flows_in_memory}
              onChange={(e) =>
                setLocal({ ...local, max_flows_in_memory: Math.max(200, Number(e.target.value) || 4000) })
              }
              className="input-field w-full px-3 py-2 font-mono tabular-nums text-xs"
            />
          </div>
          <div className="space-y-1">
            <label className="text-[10px] text-slate-400">历史会话自动保留上限</label>
            <input
              type="number"
              min={5}
              max={200}
              value={local.max_saved_sessions}
              onChange={(e) =>
                setLocal({ ...local, max_saved_sessions: Math.max(5, Number(e.target.value) || 30) })
              }
              className="input-field w-full px-3 py-2 font-mono tabular-nums text-xs"
            />
          </div>
        </div>

        <div className="space-y-2">
          <SettingToggle
            label="抓包时实时检测高危凭据与隐私泄露"
            checked={local.auto_analyze_live}
            onChange={(v) => setLocal({ ...local, auto_analyze_live: v })}
          />
          <SettingToggle
            label="安全告警默认直接显示原文（关闭则自动脱敏）"
            checked={local.default_show_values}
            onChange={(v) => setLocal({ ...local, default_show_values: v })}
          />
          <SettingToggle
            label="通知栏显示实时抓包计数"
            checked={local.enable_notifications}
            onChange={(v) => setLocal({ ...local, enable_notifications: v })}
          />
        </div>

        <button onClick={handleSave} className="btn-primary w-full py-2.5 flex items-center justify-center gap-1.5">
          <Save className="w-3.5 h-3.5" /> 保存全部设置
        </button>
      </div>

      {/* PC Collab */}
      <div className="card p-4 space-y-2.5">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Shield className="w-4 h-4 text-emerald-400" /> PC 大屏无端口协同
        </h3>
        <p className="text-[11px] text-slate-400 leading-relaxed">
          手机端仅监听 0600 Root Unix Socket（零开放 TCP 端口）。USB 连接电脑后执行以下命令映射即可在大屏浏览：
        </p>
        <div className="bg-canvas/85 border border-white/[0.07] rounded-xl p-2.5 font-mono text-[10px] text-sky-300 break-all">
          {adbCmd}
        </div>
        <button
          onClick={() => {
            navigator.clipboard?.writeText(adbCmd);
            ksuToast('已复制 adb forward 命令');
          }}
          className="btn-ghost px-3 py-2 text-[11px] flex items-center gap-1.5"
        >
          <Copy className="w-3.5 h-3.5" /> 复制映射命令
        </button>
      </div>

      {/* Custom Pre-Hook Scripts (only shown when Frida backend is compiled in) */}
      {Boolean(health?.frida_enabled) && (
        <div className="card p-4 space-y-3">
          <h3 className="text-sm font-semibold flex items-center gap-2">
            <FileCode className="w-4 h-4 text-amber-400" /> 自定义前置 Hook 脚本
          </h3>
          <div className="space-y-1.5">
            {scripts.map((sc) => (
              <div key={sc.name} className="flex items-center justify-between card-subtle px-3 py-2">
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
            className="input-field w-full px-3 py-2 font-mono"
            placeholder="my_hook.js"
          />
          <textarea
            value={scriptContent}
            onChange={(e) => setScriptContent(e.target.value)}
            rows={5}
            className="input-field w-full p-2.5 font-mono text-[11px]"
          />
          <button onClick={handleSaveScript} className="btn-ghost w-full py-2 font-medium">
            保存自定义脚本
          </button>
        </div>
      )}
    </div>
  );
};

const InfoRow: React.FC<{ label: string; value: string; good?: boolean }> = ({ label, value, good }) => (
  <div className="card-subtle px-3 py-2.5">
    <div className="text-[10px] text-slate-500 flex items-center gap-1.5">
      {good !== undefined && (
        <span className={`w-1.5 h-1.5 rounded-full ${good ? 'bg-emerald-400' : 'bg-amber-400'}`} />
      )}
      {label}
    </div>
    <div className="font-mono text-slate-100 truncate mt-0.5">{value}</div>
  </div>
);

const SettingToggle: React.FC<{ label: string; checked: boolean; onChange: (v: boolean) => void }> = ({
  label,
  checked,
  onChange,
}) => (
  <button
    onClick={() => onChange(!checked)}
    className="w-full flex items-center justify-between card-subtle px-3 py-2.5 text-left transition hover:border-white/15"
  >
    <span className="text-slate-200 text-[11px] pr-3">{label}</span>
    <span
      className={`w-8 rounded-full relative shrink-0 transition ${
        checked ? 'bg-sky-400' : 'bg-slate-700'
      }`}
      style={{ height: '18px' }}
    >
      <span
        className={`absolute top-[2px] w-3.5 h-3.5 rounded-full bg-white shadow transition-all ${
          checked ? 'left-[16px]' : 'left-[2px]'
        }`}
      />
    </span>
  </button>
);
