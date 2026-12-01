#!/usr/bin/env bash
# Builds Demo.xcodeproj for the iOS Simulator, installs and launches the app,
# checks it is still running, and saves real screenshots to Demo/Screenshots/.
# Optional: SIM_UDID=<udid> to pick a specific simulator.
set -euo pipefail

RUNNER_TEMP="${RUNNER_TEMP:-/tmp}"
BUNDLE_ID="com.rajatlakhina.AgentBoundaryDemo"
OUT="Demo/Screenshots"
mkdir -p "$OUT"

UDID="${SIM_UDID:-}"
if [ -z "$UDID" ]; then
UDID=$(xcrun simctl list devices available -j | python3 -c '
import json, re, sys
devices = json.load(sys.stdin)["devices"]
version = lambda runtime: [int(n) for n in re.findall(r"\d+", runtime)]
for runtime, items in sorted(devices.items(), key=lambda kv: version(kv[0]), reverse=True):
    if "iOS" not in runtime:
        continue
    for d in items:
        if d["name"].startswith("iPhone") and "Pro" in d["name"] and "Max" not in d["name"]:
            print(d["udid"]); sys.exit(0)
sys.exit(1)') || { echo "No available iPhone Pro simulator found; set SIM_UDID." >&2; exit 1; }
fi
echo "Using simulator $UDID"

xcrun simctl boot "$UDID" || true
xcrun simctl bootstatus "$UDID" -b

xcodebuild -project Demo.xcodeproj -scheme Demo -configuration Debug \
  -destination "id=$UDID" -derivedDataPath build CODE_SIGNING_ALLOWED=NO build

APP="build/Build/Products/Debug-iphonesimulator/Demo.app"
xcrun simctl install "$UDID" "$APP"
xcrun simctl status_bar "$UDID" override --time "9:41" --batteryState charged --batteryLevel 100 || true

shoot () {
  local name="$1"; shift
  xcrun simctl terminate "$UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
  xcrun simctl launch "$UDID" "$BUNDLE_ID" "$@"
  sleep 8
  # Fails if the app crashed after launch: a running app has a numeric PID in column one.
  xcrun simctl spawn "$UDID" launchctl list > "$RUNNER_TEMP/processes.txt"
  awk -v id="$BUNDLE_ID" 'index($0, id) && $1 ~ /^[0-9]+$/ { found = 1 } END { exit !found }' "$RUNNER_TEMP/processes.txt"
  xcrun simctl io "$UDID" screenshot "$OUT/$name.png"
  # Trim 3 px on the sides and top (black rounded-corner pixels) and 90 px at the bottom
  # (the home indicator, which would otherwise cross content).
  W=$(sips -g pixelWidth "$OUT/$name.png" | awk '/pixelWidth/ {print $2}')
  H=$(sips -g pixelHeight "$OUT/$name.png" | awk '/pixelHeight/ {print $2}')
  sips -c $((H - 93)) $((W - 6)) --cropOffset 3 3 "$OUT/$name.png" >/dev/null
}

shoot verdicts -screen verdicts
shoot verdicts-bottom -screen verdicts -scroll bottom
shoot spec -screen spec
shoot lint -screen lint
ls -la "$OUT"
