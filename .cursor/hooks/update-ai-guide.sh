#!/usr/bin/env bash
# After Go/config edits, refresh AGENTS.md snapshot (debounced, non-blocking).
set -euo pipefail

INPUT="$(cat)"
FILE_PATH="$(echo "$INPUT" | python3 -c "
import sys, json
d = json.load(sys.stdin)
for k in ('file_path', 'path', 'filePath', 'edited_file'):
    if d.get(k):
        print(d[k])
        break
" 2>/dev/null || true)"

[[ -z "$FILE_PATH" ]] && exit 0

# Skip guide/hook files to avoid update loops.
case "$FILE_PATH" in
  AGENTS.md|script/gen-ai-guide.sh|.cursor/*) exit 0 ;;
esac

# Only react to source/config changes.
should_run=0
[[ "$FILE_PATH" == *.go ]] && should_run=1
[[ "$FILE_PATH" == *.yml || "$FILE_PATH" == *.yaml ]] && should_run=1
[[ "$should_run" -eq 0 ]] && exit 0

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STAMP="$ROOT/.cursor/.ai-guide-last-run"
NOW=$(date +%s)
LAST=0
[[ -f "$STAMP" ]] && LAST=$(cat "$STAMP" 2>/dev/null || echo 0)

# Debounce: at most once per 30 seconds.
if (( NOW - LAST < 30 )); then
  exit 0
fi

echo "$NOW" > "$STAMP"
"$ROOT/script/gen-ai-guide.sh" >/dev/null 2>&1 || true
exit 0
