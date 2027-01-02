#!/usr/bin/env bash
# Regenerates the AUTO-GENERATED section in AGENTS.md from the current tree.
set -euo pipefail

ROOT="$(readlink -m "$(dirname "${BASH_SOURCE[0]}")/..")"
GUIDE="$ROOT/AGENTS.md"
MARK_BEGIN='<!-- AUTO-GENERATED:BEGIN -->'
MARK_END='<!-- AUTO-GENERATED:END -->'

if [[ ! -f "$GUIDE" ]] || ! grep -Fqx "$MARK_BEGIN" "$GUIDE" || ! grep -Fqx "$MARK_END" "$GUIDE"; then
  echo "Skipping optional local guide snapshot."
  exit 0
fi

gen_snapshot() {
  local now commit go_ver
  now="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  commit="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo 'unknown')"
  go_ver="$(grep '^go ' "$ROOT/go.mod" | awk '{print $2}')"

  echo "## 代码结构快照"
  echo
  echo "| 项 | 值 |"
  echo "|----|-----|"
  echo "| 最后更新 | $now |"
  echo "| Git HEAD | \`$commit\` |"
  echo "| Go 版本 | $go_ver |"
  echo "| Go 源文件 | $(find "$ROOT" -name '*.go' ! -path '*/.git/*' | wc -l | tr -d ' ') |"
  echo

  echo "### 包目录"
  echo
  echo '```'
  # Top-level packages with .go file counts (exclude test-only roots)
  while IFS= read -r dir; do
    local count rel
    count="$(find "$dir" -maxdepth 1 -name '*.go' ! -name '*_test.go' 2>/dev/null | wc -l | tr -d ' ')"
    [[ "$count" -eq 0 ]] && continue
    if [[ "$dir" == "$ROOT" ]]; then
      rel="(root)"
    else
      rel="${dir#$ROOT/}"
    fi
    printf '%-28s %2s .go files\n' "$rel/" "$count"
  done < <(find "$ROOT" -type d ! -path '*/.git/*' ! -path '*/bin/*' ! -path '*/dist/*' ! -path '*/test/*' -exec sh -c 'ls "$1"/*.go >/dev/null 2>&1' _ {} \; -print | sort)
  echo '```'
  echo

  echo "### 主要依赖（go.mod）"
  echo
  echo '```'
  awk '/^require \($/ {block=1; next} block && /^\)/ {exit} block && $1 !~ /^\/\// {print}' "$ROOT/go.mod"
  echo '```'
  echo

  echo "### 测试入口"
  echo
  echo '```bash'
  echo 'make test                              # 单元测试'
  echo 'make e2e                               # service 端到端（-tags e2e）'
  echo 'go test ./vpn/...                      # VPN 包（无需 root）'
  echo 'make vpn-docker-test                   # Docker VPN 集成'
  echo '```'
  echo

  if git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "### 近期变更文件（工作区有变更时列工作区，否则列最近一次提交）"
    echo
    local changed
    changed="$( {
      if [[ -n "$(git -C "$ROOT" status --porcelain)" ]]; then
        git -C "$ROOT" diff --name-only --diff-filter=ACMRT HEAD
        git -C "$ROOT" ls-files --others --exclude-standard
      else
        git -C "$ROOT" diff --name-only --diff-filter=ACMRT HEAD~1 HEAD 2>/dev/null || true
      fi
    } | sort -u | awk '/\.(go|md|yml|sh)$/ && $0 != "AGENTS.md" && shown++ < 20' )"
    if [[ -n "$changed" ]]; then
      echo '```'
      echo "$changed"
      echo '```'
    else
      echo "_（无近期 .go/.md/.yml 变更）_"
    fi
    echo
  fi

  echo "### 关键协议 ID"
  echo
  echo "| 协议 | 常量位置 |"
  echo "|------|----------|"
  while IFS= read -r line; do
    local loc proto
    loc="$(echo "$line" | sed 's|'"$ROOT"'/||' | cut -d: -f1-2)"
    proto=$(echo "$line" | grep -oE '"/pnet/[^"]+"' | tr -d '"')
    [[ -n "$proto" ]] && printf '| `%s` | `%s` |\n' "$proto" "$loc"
  done < <(grep -rnE 'Protocol(ID)?[[:space:]]*=[[:space:]]*"/pnet/' "$ROOT"/tunnel "$ROOT"/vpn "$ROOT"/service 2>/dev/null | grep -v '_test.go' | sort -u) \
    || echo "| — | 运行 make ai-guide 后填充 |"
}

TMP="$(mktemp)"
{
  echo "$MARK_BEGIN"
  echo "<!-- 以下内容由 script/gen-ai-guide.sh 生成，请勿手工编辑 -->"
  echo
  gen_snapshot
  echo "$MARK_END"
} > "$TMP"

# Replace marked section in AGENTS.md
python3 - "$GUIDE" "$TMP" "$MARK_BEGIN" "$MARK_END" <<'PY'
import sys
from pathlib import Path

guide_path, tmp_path, begin, end = sys.argv[1:5]
guide = Path(guide_path).read_text(encoding="utf-8")
new_block = Path(tmp_path).read_text(encoding="utf-8").strip()

b = guide.find(begin)
e = guide.find(end)
if b == -1 or e == -1:
    raise SystemExit(f"markers not found in {guide_path}")

e += len(end)
updated = guide[:b] + new_block + guide[e:]
Path(guide_path).write_text(updated, encoding="utf-8")
PY

rm -f "$TMP"
echo "Updated $GUIDE"
