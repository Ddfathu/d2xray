#!/usr/bin/env bash
# d2xray v0.4.44 manual build (same pipeline as prior versions; no Gradle).
set -e
JDK=~/android-toolchain/jdk17
KOTLINC=~/android-toolchain/kotlinc/bin/kotlinc
BT=~/android-toolchain/sdk/build-tools/34.0.0
AJ=~/android-toolchain/sdk/platforms/android-34/android.jar
JJ=~/workspace/xraywarp-prep/json.jar
ROOT=~/workspace/d2xray
export JAVA_HOME=$JDK PATH=$JDK/bin:$PATH
cd $ROOT/manual-build
# 1) resources
$BT/aapt2 compile --dir $ROOT/app/src/main/res -o res-compiled.zip
# 2) link base.apk (res-compiled.zip MUST be a positional input)
$BT/aapt2 link -o build/base.apk -I $AJ --manifest AndroidManifest.xml \
  --min-sdk-version 26 --target-sdk-version 34 \
  --version-code 72 --version-name 0.4.44 res-compiled.zip
# 3) Kotlin (ALL app sources, -include-runtime is mandatory)
$KOTLINC $ROOT/app/src/main/java/com/d2xray/app/*.kt -cp $AJ:$JJ -include-runtime -d build/classes.jar
# 4) dex
rm -rf build/dex && mkdir -p build/dex
$BT/d8 --lib $AJ --output build/dex build/classes.jar
# 5) assemble: classes.dex at zip root + assets/ directory
cp build/base.apk build/unsigned.apk
(cd build/dex && zip -q ../unsigned.apk classes.dex)
(cd $ROOT/app/src/main && zip -q -r $ROOT/manual-build/build/unsigned.apk assets)
mkdir -p build/lib/arm64-v8a && cp $ROOT/cloudflared/libcloudflared.so build/lib/arm64-v8a/libcloudflared.so
(cd build && zip -q -0 -r unsigned.apk lib)
# 6) align + sign with the permanent key (PEM form of ~/workspace/d2xray-signing/)
$BT/zipalign -f 4 build/unsigned.apk build/aligned.apk
$BT/apksigner sign --ks $KS_PATH --ks-type PKCS12 --ks-pass pass:$KS_PASS --key-pass pass:$KS_PASS \
  --out d2xray-v0.4.44.apk build/aligned.apk
$BT/apksigner verify --print-certs d2xray-v0.4.44.apk | head -4
ls -la d2xray-v0.4.44.apk
echo BUILD_OK
