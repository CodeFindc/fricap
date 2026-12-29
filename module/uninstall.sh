#!/system/bin/sh
# Stop fricapd cleanly on module uninstall (preserve /data/adb/fricap/sessions unless manually removed)
DATA_DIR="/data/adb/fricap"
PID_FILE="$DATA_DIR/run/fricapd.pid"
if [ -f "$PID_FILE" ]; then
  PID="$(cat "$PID_FILE" 2>/dev/null)"
  if [ -n "$PID" ] && [ -r "/proc/$PID/cmdline" ]; then
    if tr '\0' ' ' < "/proc/$PID/cmdline" 2>/dev/null | grep -q "fricap"; then
      kill -TERM "$PID" 2>/dev/null || true
      sleep 1
    fi
  fi
fi
rm -f "$DATA_DIR/run/fricapd.sock" "$DATA_DIR/run/fricapd.pid"
