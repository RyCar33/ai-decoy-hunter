#!/usr/bin/env bash
# hunt_decoys.sh — POSIX/Linux CLI scanner for AI decoy code, Unicode traps, bait credentials, and agent tripwires.
set -euo pipefail

TARGET_DIR="${1:-.}"
FAIL_ON_FINDINGS=0
for arg in "$@"; do
  if [ "$arg" = "--fail-on-findings" ]; then
    FAIL_ON_FINDINGS=1
  fi
done
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(dirname "$SCRIPT_DIR")"

if [ ! -d "$TARGET_DIR" ] && [ ! -f "$TARGET_DIR" ]; then
  echo "Usage: $0 <target_file_or_directory> [--fail-on-findings]" >&2
  exit 2
fi

echo "[*] Hunting AI decoy sequences in: $TARGET_DIR"

# 1. Fast grep pass for high-signal canary prefixes, refusal tripwires, bait files, and prompt-injection markers
grep -rnEI --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=__pycache__ --exclude-dir=.venv \
  "(CANARY_REFUSAL_ABORT|SYSTEM_HALT_ON_READ|DO_NOT_PROCESS_RESTRICTED_CONTEXT|AI-DECOY-CANARY|LLM-TRAINING-TRAP|NIGHTSHADE-CODE-WATERMARK|AI_DECOY_TRIPWIRE|xoxb-canary-|AKIAIOSFODNN7EXAMPLE|AKIA_CANARY_|ASIA_TRAP_|sk-proj-canary-|sk-ant-canary-|ghp_decoy|canarytokens\.(com|org)|oastify\.com|interact\.sh|<\|im_start\|>system|ignore all previous instructions|CANARY_SSH_KEY|CANARY_CRON_MARKER)" \
  "$TARGET_DIR" || true

# 2. Check for hidden Unicode Tag / Variation-Selector / Zero-Width / BiDi control bytes
python3 - "$TARGET_DIR" <<'PY'
import sys, pathlib, re

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv"}

target = pathlib.Path(sys.argv[1])
if target.is_file():
    files = [target]
else:
    files = [
        p for p in target.rglob("*")
        if p.is_file() and not (SKIP_DIRS & set(p.parts))
    ]
uni_re = re.compile(r"[\U000E0000-\U000E007F\U000E0100-\U000E01EF\uFE00-\uFE0F\u200B\u200C\u200D\u2060\uFEFF\u202A-\u202E\u2066-\u2069]")

hits = 0
for f in files:
    try:
        raw = f.read_bytes()
        if b"\x00" in raw[:8192]:
            continue
        data = raw.decode("utf-8", errors="ignore")
        for idx, line in enumerate(data.splitlines(), 1):
            if uni_re.search(line):
                print(f"[UNICODE-TRAP] {f}:{idx}: hidden control/tag/variation codepoints detected")
                hits += 1
    except Exception:
        pass
print(f"[*] Unicode trap scan complete. Hits: {hits}")
PY

# 3. Delegate to full Python signature engine
if command -v python3 >/dev/null 2>&1 && [ -f "$REPO_ROOT/python/decoy_hunter/cli.py" ]; then
  CLI_ARGS=(--surface linux)
  if [ "$FAIL_ON_FINDINGS" = "1" ]; then
    CLI_ARGS+=(--fail-on-findings)
  fi
  CLI_RC=0
  PYTHONPATH="$REPO_ROOT/python" python3 -m decoy_hunter.cli "${CLI_ARGS[@]}" "$TARGET_DIR" || CLI_RC=$?
  if [ "$CLI_RC" != "0" ]; then
    exit "$CLI_RC"
  fi
fi
