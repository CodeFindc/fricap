# friCap — KernelSU 移动端抓包与流量分析模块（Rust + friTap）

基于 [fkie-cad/friTap](https://github.com/fkie-cad/friTap)（Agent ABI v3）构建的 **纯 Rust 统一核心** KernelSU / KernelSU-Next / APatch 移动端 TLS 抓包与流量分析模块。

## 核心特性

- **单一原生 Rust 二进制 (`fricap`)**：直接静态链接官方 `frida-core-devkit` (`libfrida-core.a`)，通过 `fricapd` / `fricapctl` 多调用软链运作，无 Python/Termux 依赖、无 GC 信号冲突、低内存常驻。
- **免 `frida-server` 无端口直连**：默认通过 `FRIDA_DEVICE_TYPE_LOCAL` 以 root 注入目标进程，不监听 `27042` 端口；同时支持切换到外部 `frida-server` / `Florida` 自定义地址。
- **零 TCP 端口 WebUI 通信**：`fricapd` 默认仅监听 `0600` Root 专属 Unix Domain Socket（`/data/adb/fricap/run/fricapd.sock`），KernelSU WebUI 通过官方 Bridge（`ksu.exec` / `ksu.spawn`）调用 `fricapctl` 完成 RPC 与 JSONL 实时流推送，彻底规避 Android WebView Mixed Content 拦截与本地端口探测。
- **全协议零拷贝解码**：HTTP/1.1（gzip/deflate/brotli/zstd 解压 + Chunked）、HTTP/2（帧 + HPACK 多路复用）、HTTP/3 / QUIC（QUICHE 事件）、WebSocket（RFC 6455 分帧）、gRPC & 无 Schema Protobuf 递归 Wire 树解码。
- **实时与离线流量分析引擎（SIMD）**：
  - `credentials`：Bearer/Basic Auth、JWT（含 `alg:none` 高危告警）、25+ 种 API Key / PEM 私钥、URL/JSON 凭据（默认脱敏）。
  - `privacy`：邮箱、手机号、IMEI（Luhn）、银行卡 PAN（Luhn）、Android ID、GAID、MAC、经纬度坐标及合规标签（`PIPL` / `GDPR` / `CCPA` / `PCI-DSS`）。
  - `ioc`：通信域名、IP:Port、URL、User-Agent、Server 指纹、响应体 SHA-256。
  - `attribution`：复用上游 `sdk_signatures.json` / `trackers.json` / `public_suffix_list.dat`，区分传输库与发起方 SDK，自动计算第一方 vs 第三方/追踪器占比。
  - **金丝雀漏出追踪 (`find_values`)**：自动派生原文、URL 编码、Base64、Hex、MD5、SHA-1、SHA-256 七种变形全量追踪。
  - **阶段打标与对比 (`mark_phase` & `diff`)**：抓包中随时插入阶段锚点，支持阶段间或跨会话 A/B 端点差异对比。
- **桌面端互通与一键自解密导出**：
  - **`.tap` v1（`FLOW_SCHEMA_VERSION = 3`）**：二进制布局兼容上游 `friTap`，导出后可在 PC 直接 `fritap capture.tap` 回放。
  - **自解密 `.pcapng`**：内嵌标准 Decryption Secrets Block (`0x0000000A`, `TLSK`)，Wireshark 打开单文件即可自动解密。
  - **HAR v1.2**、**`keys.log`** 与 **Markdown 审计报告**。

## 目录结构

```text
crates/
  frida-devkit-sys/   # 精简 _frida_g_* / frida-core.h 静态 FFI 绑定
  fricap-frida/       # Local/Remote 设备、ABI v3 config_batch/anti 握手、gracefulDetach、APK/Maps 预探测
  fricap-proto/       # 流重组、HTTP/1.1 / H2 HPACK / H3 / WS / gRPC / Protobuf 解码与过滤语法
  fricap-format/      # .tap v1 读写器、自解密 .pcapng (DSB)、HAR v1.2、Markdown 报告
  fricap-analysis/    # SIMD 凭据/隐私/IOC/Protobuf 分析器、SDK 归因、Digest、金丝雀、Diff
  fricap/             # 多调用主程序 (daemon / ctl / dev-server / doctor)
upstream/             # 上游 fkie-cad/friTap 资产同步脚本 (sync_fritap.py)
webui/                # 移动端触屏 WebUI (React + TypeScript + Tailwind + Vite -> module/webroot)
module/               # KernelSU 模块模板 (module.prop / customize.sh / service.sh / action.sh / uninstall.sh)
scripts/              # 本机工具链安装、PC 预览与一键打包脚本
```

## 快速构建与调试

```powershell
# 1. 初始化工具链（便携版 NDK r27c + frida-core-devkit 17.32.3 + Rust Android target）
powershell -ExecutionPolicy Bypass -File scripts/setup-toolchain.ps1

# 2. 同步上游 friTap Agent 与归因指纹库
python upstream/sync_fritap.py --ref main

# 3. 本地 PC 预览（带离线示例流量回放，含 H2 / gRPC / Tracker / 告警）
powershell -ExecutionPolicy Bypass -File scripts/dev-preview.ps1

# 4. 打包可刷入的 KernelSU 模块 ZIP
powershell -ExecutionPolicy Bypass -File scripts/package-module.ps1 -Arch arm64
```

生成包位于 `dist/friCap-v0.1.0-arm64.zip`，通过 KernelSU Manager 刷入并重启后，点击模块列表中的 **WebUI** 按钮即可使用。

## PC 大屏协同（零开放端口）

```bash
adb forward tcp:8899 localfilesystem:/data/adb/fricap/run/fricapd.sock
# 然后在 PC 浏览器访问 http://127.0.0.1:8899
```

> **合规提示**：请仅在您拥有合法授权的设备与应用上使用本工具进行调试、安全评估与隐私合规审计。
