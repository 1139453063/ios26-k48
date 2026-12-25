#!/bin/bash
# Build a full merged iPhone19,7 iOS 27.3.1 APFS System image for sweet.
# Run from the repository root.  Requires: unzip, ipsw (AEA), apfs-tool built at $APFS_TOOL.
# usage: tools/apfs/mkimage27-sweet.sh IPSW WORK [OUT.apfs]
set -euo pipefail
REPO=$(pwd)
IPSW=$(realpath "$1")
WORK=${2:-/mnt/work/ios27apfs}
OUT=${3:-$WORK/system27-18pm.apfs}
APFS_TOOL=${APFS_TOOL:-$WORK/apfs-tool}
mkdir -p "$WORK/raw"
echo "== manifest =="
unzip -q -o "$IPSW" BuildManifest.plist -d "$WORK"
python3 - "$WORK/BuildManifest.plist" > "$WORK/parts.sh" <<'PY'
import plistlib, sys
m = plistlib.load(open(sys.argv[1], 'rb'))
bi = next(b for b in m['BuildIdentities'] if b.get('Info', {}).get('DeviceClass') == 'v64sap')
man = bi['Manifest']
for k, var in (('OS','OS'), ('Cryptex1,SystemOS','SYSOS'), ('Cryptex1,AppOS','APPOS'), ('DeviceTree','DT')):
    print(f"{var}={man[k]['Info']['Path']}")
PY
cat "$WORK/parts.sh"
source "$WORK/parts.sh"
echo "== unzip images =="
( cd "$WORK/raw" && unzip -q -o "$IPSW" "$OS" "$SYSOS" "$APPOS" "$DT" )
decrypt() {
  local f="$1"
  if [ "${f%.aea}" != "$f" ]; then
    echo "decrypt $f" >&2
    ipsw fw aea "$WORK/raw/$f" -o "$WORK/raw" >&2
    rm -f "$WORK/raw/$f"
    f=${f%.aea}
  fi
  echo "$WORK/raw/$f"
}
OSD=$(decrypt "$OS")
SYSOSD=$(decrypt "$SYSOS")
APPOSD=$(decrypt "$APPOS")
mkdir -p "$WORK/cryptex"
echo "== extract rootfs =="
rm -rf "$WORK/rootfs"; mkdir -p "$WORK/rootfs"
"$APFS_TOOL" extract "$OSD" / "$WORK/rootfs"
rm -f "$OSD"
echo "== extract SystemOS =="
rm -rf "$WORK/cryptex/os"
"$APFS_TOOL" extract "$SYSOSD" / "$WORK/cryptex/os"
rm -f "$SYSOSD"
echo "== extract AppOS =="
rm -rf "$WORK/cryptex/app"
"$APFS_TOOL" extract "$APPOSD" / "$WORK/cryptex/app"
rm -f "$APPOSD"
if [ -f "$WORK/raw/$DT" ]; then
  ipsw img4 im4p extract "$WORK/raw/$DT" -o "$WORK/DeviceTree.bin" >/dev/null || true
fi
echo "== merge tree =="
rm -rf "$WORK/merged"
mv "$WORK/rootfs" "$WORK/merged"
mkdir -p "$WORK/merged/private/preboot/Cryptexes"
mv "$WORK/cryptex/os" "$WORK/merged/private/preboot/Cryptexes/OS"
mv "$WORK/cryptex/app" "$WORK/merged/private/preboot/Cryptexes/App"
W="$WORK/merged"
cachedir="$W/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld"
mkdir -p "$W/System/Library/Caches"
if [ -d "$cachedir" ]; then
  rm -rf "$W/System/Library/Caches/com.apple.dyld"
  mv "$cachedir" "$W/System/Library/Caches/com.apple.dyld"
fi
ln -sfn /System/Library/Caches/com.apple.dyld "$cachedir"
python3 - "$W" <<'PY'
import os, shutil, sys
work = sys.argv[1]
for c in ("OS", "App"):
    base = os.path.join(work, "private/preboot/Cryptexes", c)
    for dp, dns, fns in os.walk(base):
        rel_dir = os.path.relpath(dp, base)
        if c == "OS" and rel_dir.startswith("System/Library/Caches/com.apple.dyld"):
            dns[:] = []; continue
        for name in fns:
            src = os.path.join(dp, name)
            rel = os.path.relpath(src, base)
            dst = os.path.join(work, rel)
            if os.path.lexists(dst):
                continue
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if os.path.islink(src):
                os.symlink(os.readlink(src), dst)
            else:
                shutil.copy2(src, dst)
PY
echo "== var prep + stage0 =="
mkdir -p "$W/private/var/db/diagnostics/timesync" "$W/private/var/db/uuidtext" "$W/private/var/keybags"
: > "$W/private/var/db/diagnostics/.migrated"
: > "$W/private/var/db/uuidtext/.migrated"
: > "$W/private/var/db/diagnostics/timesync/.migrated"
cat > "$W/private/var/keybags/systembag.kb" <<'KB'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>KeyBagKeys</key><data>U1dFRVQ=</data></dict></plist>
KB
chmod 0600 "$W/private/var/keybags/systembag.kb"
mkdir -p "$W/System/var-skel"
python3 - "$W" <<'PYS'
import os, shutil, sys
work = sys.argv[1]
src = os.path.join(work, "private/var")
dst = os.path.join(work, "System/var-skel")
for name in os.listdir(src):
    if name == "staged_system_apps":
        continue
    a = os.path.join(src, name); b = os.path.join(dst, name)
    if os.path.islink(a):
        os.symlink(os.readlink(a), b)
    elif os.path.isdir(a):
        shutil.copytree(a, b, symlinks=True)
    else:
        shutil.copy2(a, b)
os.symlink("/Applications", os.path.join(dst, "staged_system_apps"))
PYS
if [ -f "$REPO/tools/apfs/stage0" ] && [ -f "$W/sbin/launchd" ]; then
  mv "$W/sbin/launchd" "$W/sbin/launchd.darwin"
  cp "$REPO/tools/apfs/stage0" "$W/sbin/launchd"
  chmod 755 "$W/sbin/launchd"
fi
echo "== de-PAC arm64e =="
python3 "$REPO/tools/de-pac-arm64e.py" --root "$W" > "$WORK/depac.log" 2>&1 || { tail -40 "$WORK/depac.log"; exit 1; }
tail -5 "$WORK/depac.log"
echo "== mkapfs =="
python3 "$REPO/tools/apfs/mkapfs.py" -z -o "$OUT" System="$W" > "$WORK/mkapfs.log" 2>&1 || { tail -40 "$WORK/mkapfs.log"; exit 1; }
tail -3 "$WORK/mkapfs.log"
echo "== verify =="
"$APFS_TOOL" info "$OUT" | head -12
"$APFS_TOOL" ls "$OUT" / | head -8
"$APFS_TOOL" ls "$OUT" /sbin | head -5
ls -lh "$OUT"
sha256sum "$OUT" > "$OUT.sha256"
