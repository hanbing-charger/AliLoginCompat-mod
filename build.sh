#!/usr/bin/env bash
# AliLoginCompat-mod 一键构建
# 依赖：python3、JDK(javac/java)、apksigner、android.jar、r8(d8)jar、上游 alpha.7 APK、两个安全库
# 可用环境变量覆盖下面各项默认路径。
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
UPSTREAM_APK="${UPSTREAM_APK:-$HERE/../AliLoginCompat-0.2.0-alpha.7-arm64.apk}"
TAOBAO_LIB="${TAOBAO_LIB:-$HERE/../taobao_libsgmainso-6.8.261102.so}"
IDLEFISH_LIB="${IDLEFISH_LIB:-$HERE/../idlefish_libsgmainso-6.7.260202.so}"
ANDROID_JAR="${ANDROID_JAR:-$HERE/../plat36/android-36/android.jar}"
R8_JAR="${R8_JAR:-$HERE/../r8-9.6.3.jar}"
OUT="${OUT:-$HERE/dist/AliLoginCompat-alpha7-patched-pop3-signed.apk}"
WORK="${WORK:-$(mktemp -d)}"
KEEP_WORK="${KEEP_WORK:-0}"

echo "== 0. 检查输入 =="
for f in "$UPSTREAM_APK" "$TAOBAO_LIB" "$IDLEFISH_LIB" "$ANDROID_JAR" "$R8_JAR"; do
  [ -f "$f" ] || { echo "缺少文件: $f"; exit 1; }
done
mkdir -p "$WORK" "$(dirname "$OUT")"
cp "$HERE/signing/ali_sign.p12" "$WORK/ali_sign.p12"   # ali_repatch 以 cwd 找 keystore

echo "== 1. 二进制补丁 + profile 更新 + 首次签名 =="
( cd "$WORK" && python3 "$HERE/scripts/ali_repatch.py" \
    --apk "$UPSTREAM_APK" --taobao-lib "$TAOBAO_LIB" --idlefish-lib "$IDLEFISH_LIB" \
    --out "$WORK/step1.apk" )

echo "== 2. 编译 PopDenyCloser -> classes.dex =="
mkdir -p "$WORK/classes" "$WORK/dex"
javac -source 8 -target 8 -bootclasspath "$ANDROID_JAR" -cp "$HERE/java/stubs" \
      -d "$WORK/classes" \
      $(find "$HERE/java/stubs" -name '*.java') "$HERE/java/PopDenyCloser.java" 2>/dev/null
java -cp "$R8_JAR" com.android.tools.r8.D8 --min-api 28 \
     --lib "$ANDROID_JAR" --output "$WORK/dex" \
     $(find "$WORK/classes/io" -name '*.class')

echo "== 3. 打包（classes2.dex + xposed_init）并最终签名 =="
python3 - "$WORK/step1.apk" "$WORK/dex/classes.dex" "$WORK/step2.apk" <<'PY'
import sys, zipfile
src, dex, dst = sys.argv[1], sys.argv[2], sys.argv[3]
dexdata = open(dex, 'rb').read()
zin = zipfile.ZipFile(src); zout = zipfile.ZipFile(dst, 'w')
for it in zin.infolist():
    data = zin.read(it.filename)
    if it.filename == 'assets/xposed_init' and b'PopDenyCloser' not in data:
        if not data.endswith(b'\n'): data += b'\n'
        data += b'io.github.lightjunction.alilogincompat.PopDenyCloser\n'
    zi = zipfile.ZipInfo(it.filename, date_time=it.date_time)
    zi.compress_type = it.compress_type; zi.external_attr = it.external_attr
    zout.writestr(zi, data)
zi = zipfile.ZipInfo('classes2.dex', date_time=(1981,1,1,1,1,1)); zi.compress_type = zipfile.ZIP_DEFLATED
zout.writestr(zi, dexdata); zout.close()
print('packaged ->', dst)
PY
( cd "$WORK" && apksigner sign --ks ali_sign.p12 --ks-type PKCS12 \
    --ks-pass pass:android --key-pass pass:android \
    --out "$OUT.final" step2.apk )
mv "$OUT.final" "$OUT"
apksigner verify "$OUT" && echo "VERIFY OK -> $OUT"
sha256sum "$OUT"
if [ "$KEEP_WORK" != "1" ]; then rm -rf "$WORK"; else echo "work kept: $WORK"; fi
