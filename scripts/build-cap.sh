#!/usr/bin/env bash
#
# build-cap.sh — build file .cap cua applet FIDO2 tu dong lenh, KHONG can mo Eclipse.
#
# Dung dung converter (Oracle JC Converter 3.1.0) va JC API 3.0.4 ma plugin JCOP trong Eclipse dung,
# nen ket qua tuong duong ban build tu Eclipse. Hai buoc:
#   1. javac  src/*.java  -> .class bytecode Java 7 (converter dung asm 8.0.1, khong doc noi Java 17)
#   2. converter  .class  -> fido2.cap  (+ .exp, .jca)
#
# Output: bin/com/bmc/fido2/javacard/fido2.cap
#
set -euo pipefail
cd "$(dirname "$0")/.."          # goc project
PROJ=$(pwd)

# --- duong dan cong cu (sua o day neu may khac) ------------------------------
JRE=${JRE:-/usr/local/mcuxpressoide-25.6.136/ide/plugins/org.eclipse.justj.openjdk.hotspot.jre.full.linux.x86_64_17.0.9.v20231028-0858/jre}
JCOP=${JCOP:-/run/media/mvp/MVP/Setup/eclipse-java-neon-2-win32-x86_64/eclipse/plugins/com.nxp.id.jcop.eclipse_6.9.0.12}
JCAPI="$JCOP/JTools_Module/Java_Card_Classic_API-3.0.4/api_classic.jar"
EXPROOT="$JCOP/JTools_Module/Java_Card_Classic_API-3.0.4/JCDK3.0.4_ClassicEdition/api_export_files"
CONVERTER="$JCOP/cmds/converter.sh"

# --- tham so goi/applet (khop .jcop) ----------------------------------------
PKG_NAME=com.bmc.fido2
PKG_AID="0xa0:0x00:0x00:0x06:0x47"                         # A000000647
APP_AID="0xa0:0x00:0x00:0x06:0x47:0x2f:0x00:0x01"         # A0000006472F0001
APP_CLASS=com.bmc.fido2.FIDO2Applet
PKG_VER=1.0
TARGET=3.0.4

red(){ printf '\033[31m%s\033[0m\n' "$*"; }; grn(){ printf '\033[32m%s\033[0m\n' "$*"; }
die(){ red "LOI: $*"; exit 1; }

for f in "$JRE/bin/javac" "$JCAPI" "$CONVERTER"; do [[ -e $f ]] || die "Khong thay: $f"; done
[[ -d $EXPROOT ]] || die "Khong thay export files: $EXPROOT"

CLASSES=$(mktemp -d); trap 'rm -rf "$CLASSES"' EXIT
CAPTMP=$(mktemp -d); trap 'rm -rf "$CLASSES" "$CAPTMP"' EXIT

echo "==> 1/2  Bien dich src/ -> bytecode Java 7"
"$JRE/bin/javac" -source 1.7 -target 1.7 -g -cp "$JCAPI" -d "$CLASSES" \
    src/com/bmc/fido2/*.java 2>&1 | grep -viE "warning|obsolete|bootstrap|deprecat|--release" || true
n=$(find "$CLASSES" -name '*.class' | wc -l)
((n > 0)) || die "Bien dich that bai (0 .class)."
echo "    $n file .class"

echo "==> 2/2  Convert -> CAP"
export JAVA_HOME="$JRE"
sh "$CONVERTER" Java_Card_Converter-3.1.0 \
   -classdir "$CLASSES" -exportpath "$EXPROOT" \
   -applet "$APP_AID" "$APP_CLASS" \
   -d "$CAPTMP" -out CAP EXP JCA -target "$TARGET" \
   "$PKG_NAME" "$PKG_AID" "$PKG_VER" 2>&1 \
   | grep -iE "Converter|error|warning|completed" || true

CAP=$(find "$CAPTMP" -name '*.cap' | head -1)
[[ -n $CAP ]] || die "Converter khong sinh ra .cap (xem log tren)."

# kiem chung nhanh: AID goi + applet phai nam trong CAP
tmpx=$(mktemp -d); ( cd "$tmpx"; unzip -oq "$CAP" )
hdr=$(find "$tmpx" -iname Header.cap); app=$(find "$tmpx" -iname Applet.cap)
xxd -p "$hdr" | tr -d '\n' | grep -q "a000000647"     || die "CAP thieu package AID."
xxd -p "$app" | tr -d '\n' | grep -q "a0000006472f0001" || die "CAP thieu applet AID."
rm -rf "$tmpx"

DEST="$PROJ/bin/com/bmc/fido2/javacard"
mkdir -p "$DEST"
cp "$CAPTMP/com/bmc/fido2/javacard/"fido2.{cap,exp,jca} "$DEST/"
echo
grn "================ XONG ================"
echo "CAP   : $DEST/fido2.cap  ($(stat -c%s "$DEST/fido2.cap") bytes)"
echo "sha256: $(sha256sum "$DEST/fido2.cap" | cut -d' ' -f1)"
echo "Package AID A000000647  ·  Applet AID A0000006472F0001  ·  v$PKG_VER"
