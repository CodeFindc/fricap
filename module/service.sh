#!/system/bin/sh
# Start fricapd background daemon after boot completes
MODDIR="${0%/*}"
DATA_DIR="/data/adb/fricap"
ASSETS_DIR="$MODDIR/share/fritap"
EXPORT_DIR="/sdcard/Download/friCap"
SOCK_PATH="$DATA_DIR/run/fricapd.sock"
LOG_FILE="$DATA_DIR/run/fricapd.log"

# Wait for /data decrypted & sys.boot_completed
while [ "$(getprop sys.boot_completed)" != "1" ]; do
  sleep 2
done

mkdir -p "$DATA_DIR/run" "$DATA_DIR/sessions" "$DATA_DIR/custom_scripts"
chmod 0700 "$DATA_DIR" "$DATA_DIR/run"

# Symlink tcpdump into share dir if present in bin/
if [ -f "$MODDIR/bin/tcpdump" ] && [ ! -e "$ASSETS_DIR/tcpdump_arm64_android" ]; then
  ln -sf "$MODDIR/bin/tcpdump" "$ASSETS_DIR/tcpdump_arm64_android" 2>/dev/null || true
fi

# Avoid duplicate daemon instance
PID_FILE="$DATA_DIR/run/fricapd.pid"
if [ -f "$PID_FILE" ]; then
  OLD_PID="$(cat "$PID_FILE" 2>/dev/null)"
  if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
    exit 0
  fi
fi

# Launch fricapd listening exclusively on root-only 0600 Unix Domain Socket
nohup "$MODDIR/bin/fricap" daemon \
  --data-dir "$DATA_DIR" \
  --assets-dir "$ASSETS_DIR" \
  --export-dir "$EXPORT_DIR" \
  --socket "$SOCK_PATH" \
  >> "$LOG_FILE" 2>&1 &
