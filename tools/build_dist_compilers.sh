#!/usr/bin/env bash
# Cross-compile the self-hosted Luma compiler into standalone zero-dep native host binaries for all 12 platforms.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LUMA="${LUMA:-$ROOT/build/luma}"
DIST="${DIST:-$ROOT/build/dist}"
mkdir -p "$DIST"
# Resolve caller-relative paths before entering the isolated source tree.
DIST="$(cd "$DIST" && pwd)"
if [[ "$LUMA" == */* && "$LUMA" != /* ]]; then LUMA="$PWD/$LUMA"; fi

# The full compiler cannot lower fs.readLine on compact targets. Keep
# those builds available and diagnose --batch instead of silently ignoring input.
compact_read='println("error[E0501]: batch checking needs a compact host built with a self-hosted seed");
    os.exit(1);
    return "";'
compact_chdir='switch (os.chdir(path)) {
        case ok(rc): { if (rc == 0) { return 1; } return -1; }
        case err(_): { return -1; }
    }'
if [[ "$("$LUMA" -V)" == *"native self-hosted"* ]]; then
    compact_read='return fs.readLine() ?? "";'
    compact_chdir='if (os.chdir(path) == 0) { return 1; }
    return -1;'
fi

# Each build gets its own isolated copy so all 12 platforms compile safely in parallel.
tmp_root="$(mktemp -d "${TMPDIR:-/tmp}/luma-host.XXXXXXXX")"
trap 'rm -rf "$tmp_root"' EXIT
cp -R "$ROOT"/compiler_selfhost/src/. "$tmp_root/base"

# Format: <build_target>|<host_default_id>|<host_name>|<output_filename>
PLATFORMS=(
    "x86_64|0|linux-x86_64|luma-linux-x86_64"
    "linux-arm64|1|linux-arm64|luma-linux-arm64"
    "linux-arm32|2|linux-arm32|luma-linux-arm32"
    "linux-x86|3|linux-x86|luma-linux-x86"
    "riscv64|4|linux-riscv64|luma-linux-riscv64"
    "riscv32|5|linux-riscv32|luma-linux-riscv32"
    "macos-arm64|6|macos-arm64|luma-macos-arm64"
    "macos-x86_64|7|macos-x86_64|luma-macos-x86_64"
    "windows-x86_64|8|windows-x86_64|luma-windows-x86_64.exe"
    "windows-x86|9|windows-x86|luma-windows-x86.exe"
    "windows-arm64|10|windows-arm64|luma-windows-arm64.exe"
    "windows-arm32|11|windows-arm32|luma-windows-arm32.exe"
)

build_one() {
    local entry="$1"
    local tgt tid hname outname src HOST_FILE
    IFS='|' read -r tgt tid hname outname <<< "$entry"
    src="$tmp_root/$tgt"
    cp -R "$tmp_root/base" "$src"
    HOST_FILE="$src/host_target.lm"
    case "$tgt" in
        x86_64|linux-arm64|macos-arm64|macos-x86_64|windows-x86_64|windows-arm64)
            # Keep the driver and arena sizes identical to the normal bootstrap.
            local editor_script=""
            if [[ "$tgt" != x86_64 ]]; then editor_script='/runEditor/d'; fi
            sed -e "$editor_script" -e "/^export function hostDefaultTarget()/,/^}/s/return 0;/return $tid;/" \
                -e "s/return \"linux-x86_64\";/return \"$hname\";/" \
                "$tmp_root/base/host_target.lm" > "$HOST_FILE"
            ;;
        *)
            cat > "$HOST_FILE" <<EOF
import * as fs from "fs";
import * as os from "os";
import { runDriverWithArenas } from "./entry/driver.lm";

export function hostDefaultTarget(): i64 {
    return $tid;
}

export function hostTargetName(): str {
    return "$hname";
}

export function hostReadLine(): str {
    $compact_read
}

export function hostBytesToStr(buf: u8[], off: i64, len: i64): str {
    return "";
}

export function hostChdir(path: str): i64 {
    $compact_chdir
}

export function hostRun() {
    let ir: i64[65535] = [0; 65535];
    let mem: u8[65535] = [0; 65535];
    let out: u8[65535] = [0; 65535];
    runDriverWithArenas(ir, mem, out);
}
EOF
            ;;
    esac
    # Diagnostics embed the source name. Keep the random directory out
    # of the binary and the macOS signature that covers it.
    rm -f "$DIST/$outname"
    (cd "$src" && "$LUMA" build --release --single-core --target "$tgt" main.lm -o "$DIST/$outname") > "$tmp_root/$tgt.log" 2>&1
}

pids=()
for entry in "${PLATFORMS[@]}"; do
    build_one "$entry" &
    pids+=($!)
done
fail=0
for i in "${!PLATFORMS[@]}"; do
    IFS='|' read -r tgt _ _ _ <<< "${PLATFORMS[$i]}"
    if ! wait "${pids[$i]}"; then
        fail=1
    fi
    cat "$tmp_root/$tgt.log"
done
if [[ "$fail" -ne 0 ]]; then
    exit 1
fi

# Keep the notices with standalone builds as well as release assets.
mkdir -p "$DIST/LICENSES" "$DIST/docs"
cp "$ROOT/docs/licensing.md" "$DIST/docs/"
cp "$ROOT"/{LICENSE,NOTICE,AUTHORS.md,ADDITIONAL_TERMS.md,TRADEMARK.md} "$DIST/"
cp "$ROOT"/LICENSES/*.txt "$DIST/LICENSES/"

echo "All 12 native host compiler binaries built in $DIST:"
ls -lh "$DIST"
