#!/system/bin/sh
# friCap KernelSU module installation script
SKIPUNZIP=0

ARCH_VAL="$(getprop ro.product.cpu.abi)"
case "$ARCH_VAL" in
  arm64-v8a|arm64*)
    ui_print "- Detected architecture: $ARCH_VAL"
    ;;
  x86_64*)
    ui_print "- Detected architecture: $ARCH_VAL"
    ;;
  *)
    abort "! Unsupported architecture: $ARCH_VAL (friCap currently requires arm64-v8a or x86_64)"
    ;;
esac

# Create persistent data directory (survives module upgrades)
DATA_DIR="/data/adb/fricap"
mkdir -p "$DATA_DIR/sessions" "$DATA_DIR/custom_scripts" "$DATA_DIR/patterns" "$DATA_DIR/offsets" "$DATA_DIR/run"
chmod 0700 "$DATA_DIR" "$DATA_DIR/run"

# Create multi-call symlinks for fricapd / fricapctl
BIN_DIR="$MODPATH/bin"
if [ -f "$BIN_DIR/fricap" ]; then
  chmod 0755 "$BIN_DIR/fricap"
  ln -sf fricap "$BIN_DIR/fricapd"
  ln -sf fricap "$BIN_DIR/fricapctl"
fi
if [ -f "$BIN_DIR/tcpdump" ]; then
  chmod 0755 "$BIN_DIR/tcpdump"
fi
if [ -f "$BIN_DIR/ecapture" ]; then
  chmod 0755 "$BIN_DIR/ecapture"
fi

# Ensure lifecycle scripts are executable
for s in service.sh action.sh uninstall.sh; do
  if [ -f "$MODPATH/$s" ]; then
    chmod 0755 "$MODPATH/$s"
  fi
done

# Do NOT manually alter permissions/SELinux contexts of webroot/ — KernelSU manages them.
ui_print "- Persistent data stored at $DATA_DIR"
ui_print "- Open KernelSU Manager -> Modules -> friCap -> WebUI to start!"
