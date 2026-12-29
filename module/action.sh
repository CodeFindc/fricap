#!/system/bin/sh
# KernelSU Action button: if capturing -> gracefully stop; otherwise print engine diagnostics or start daemon
MODDIR="${0%/*}"
DATA_DIR="/data/adb/fricap"
SOCK_PATH="$DATA_DIR/run/fricapd.sock"
CTL="$MODDIR/bin/fricapctl"
if [ ! -x "$CTL" ]; then
  CTL="$MODDIR/bin/fricap"
fi

echo "=== friCap Status ==="
if [ ! -S "$SOCK_PATH" ]; then
  echo "fricapd 未运行，正在启动..."
  sh "$MODDIR/service.sh"
  sleep 1
fi

STATUS_JSON="$("$CTL" ctl --socket "$SOCK_PATH" status 2>/dev/null || true)"
if [ -z "$STATUS_JSON" ]; then
  echo "错误：无法连接 $SOCK_PATH"
  "$MODDIR/bin/fricap" doctor --assets-dir "$MODDIR/share/fritap"
  exit 1
fi

echo "$STATUS_JSON"
if echo "$STATUS_JSON" | grep -q '"state":"running"'; then
  echo ""
  echo "检测到正在抓包，正在执行优雅停止 (gracefulDetach)..."
  "$CTL" ctl --socket "$SOCK_PATH" stop
  echo "已停止并落盘到 $DATA_DIR/sessions/"
else
  echo ""
  echo "当前空闲。请点击模块的 WebUI 按钮打开图形控制台。"
fi
