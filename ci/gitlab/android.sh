#!/usr/bin/env bash
set -euo pipefail
export RUNNER_TEMP="$(mktemp -d)"
trap 'rm -rf -- "$RUNNER_TEMP"' EXIT
# Existing laboratory guards require this compatibility flag.
export GITHUB_ACTIONS=true
cd android-client
test -n "$ANDROID_HOME"
test -d "$ANDROID_HOME"
if ! test -f "$ANDROID_HOME/platforms/android-36/android.jar" || ! test -x "$ANDROID_HOME/build-tools/35.0.0/aapt2"; then
  sdkmanager "platforms;android-36" "build-tools;35.0.0"
fi
test -f "$ANDROID_HOME/platforms/android-36/android.jar"
test -x "$ANDROID_HOME/build-tools/35.0.0/aapt2"
gradle --no-daemon :app:testDebugUnitTest :app:lintDebug :app:assembleDebug :app:assembleDebugAndroidTest :vpn-lab:assembleDebug :vpn-lab:assembleDebugAndroidTest :vpn-lab:lintDebug
python3 scripts/check_wireguard_apk.py app/build/outputs/apk/debug/app-debug.apk
"$ANDROID_HOME/build-tools/35.0.0/aapt" dump xmltree app/build/outputs/apk/debug/app-debug.apk AndroidManifest.xml > "$RUNNER_TEMP/wnt-manifest.txt"
if grep -F 'android.net.VpnService' "$RUNNER_TEMP/wnt-manifest.txt"; then
  echo 'Unexpected enabled VPN entry point in engine-only lab build'
  exit 1
fi
sdkmanager "emulator" "platform-tools" "system-images;android-35;google_apis;x86_64"
export ANDROID_AVD_HOME="$RUNNER_TEMP/avd"
mkdir -p "$ANDROID_AVD_HOME"
echo no | avdmanager create avd -n wnt-ci -k "system-images;android-35;google_apis;x86_64" --force
options=(-no-window -gpu swiftshader_indirect -noaudio -no-boot-anim -camera-back none)
if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then options+=(-accel off); fi
"$ANDROID_HOME/emulator/emulator" -avd wnt-ci -port 5554 "${options[@]}" > "$RUNNER_TEMP/emulator.log" 2>&1 &
emu=$!
trap 'kill "$emu" 2>/dev/null || true; wait "$emu" 2>/dev/null || true; rm -rf -- "$RUNNER_TEMP"' EXIT
export ANDROID_SERIAL=emulator-5554
timeout 1800 bash -c 'until [[ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d "\r")" == 1 ]]; do sleep 5; done'
for key in window_animation_scale transition_animation_scale animator_duration_scale; do adb shell settings put global "$key" 0; done
gradle --no-daemon :app:connectedDebugAndroidTest :vpn-lab:connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.wntDisposableLab=1
