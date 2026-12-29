#!/system/bin/sh
# Start fricapd background daemon after boot completes
MODDIR="${0%/*}"
DATA_DIR="/data/adb/fricap"
ASSETS_DIR="$MODDIR/share/fritap"
EXPORT_DIR="/sdcard/Download/friCap"
SOCK_PATH="$DATA_DIR/run/fricapd.sock"
LOG_FILE="$DATA_DIR/run/fricapd.log"

# Wait for /data decrypted & sys.boot_completed (bounded to 180s to avoid infinite hang)
WAIT_COUNT=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$WAIT_COUNT" -lt 90 ]; do
  sleep 2
  WAIT_COUNT=$((WAIT_COUNT + 1))
done

mkdir -p "$DATA_DIR/run" "$DATA_DIR/sessions" "$DATA_DIR/custom_scripts"
chmod 0700 "$DATA_DIR" "$DATA_DIR/run" "$DATA_DIR/sessions" "$DATA_DIR/custom_scripts"

# Rotate daemon log if it exceeds 5 MiB so /data cannot fill up over time
if [ -f "$LOG_FILE" ]; then
  LOG_SIZE="$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)"
  if [ "$LOG_SIZE" -gt 5242880 ]; then
    mv -f "$LOG_FILE" "${LOG_FILE}.old" 2>/dev/null || : > "$LOG_FILE"
  fi
fi

# Avoid duplicate daemon instance (verify /proc/$PID/cmdline belongs to fricap)
PID_FILE="$DATA_DIR/run/fricapd.pid"
if [ -f "$PID_FILE" ]; then
  OLD_PID="$(cat "$PID_FILE" 2>/dev/null)"
  if [ -n "$OLD_PID" ] && [ -r "/proc/$OLD_PID/cmdline" ]; then
    if tr '\0' ' ' < "/proc/$OLD_PID/cmdline" 2>/dev/null | grep -q "fricap"; then
      exit 0
    fi
  fi
fi

# Launch fricapd listening exclusively on root-only 0600 Unix Domain Socket
nohup "$MODDIR/bin/fricap" daemon \
  --data-dir "$DATA_DIR" \
  --assets-dir "$ASSETS_DIR" \
  --export-dir "$EXPORT_DIR" \
  --socket "$SOCK_PATH" \
  >> "$LOG_FILE" 2>&1 &
