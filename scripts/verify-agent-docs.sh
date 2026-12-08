#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

fail() {
  printf 'verify-agent-docs: %s\n' "$*" >&2
  exit 1
}

require_file() {
  local path="$1"
  test -f "$path" || fail "missing required file: $path"
}

require_link() {
  local file="$1"
  local needle="$2"
  rg -q --fixed-strings "$needle" "$file" || fail "$file does not reference $needle"
}

require_absent_string() {
  local needle="$1"
  if rg -n --fixed-strings "$needle" . \
    -g '!target/**' \
    -g '!.build/**' \
    -g '!.git/**' \
    -g '!.worktrees/**' \
    -g '!scripts/verify-agent-docs.sh' >&2; then
    fail "forbidden project-level external skill binding found"
  fi
}

plan_status() {
  awk 'NR > 1 && NF { print; exit }' "$1"
}

check_plans() {
  local root=docs/plans
  local file dir status target sources source
  while IFS= read -r file; do
    dir=$(dirname "$file")
    status=$(plan_status "$file")
    case "$status" in
      '状态：active')
        [[ "$dir" == "$root" ]] || fail "$file: active 计划应位于 $root"
        ;;
      '状态：done'|'状态：superseded-by '*)
        [[ "$dir" == "$root/completed" ]] || fail "$file: 已结束的计划应放入 completed/"
        if [[ "$status" != '状态：done' ]]; then
          target=${status#'状态：superseded-by '}
          [[ "$target" =~ ^(\.\./)?[0-9]{4}-[0-9]{2}-[0-9]{2}-[^/[:space:]]+\.md$ && -f "$dir/$target" && ! "$file" -ef "$dir/$target" ]] ||
            fail "$file: 替代计划无效: $target"
        fi
        ;;
      *) fail "$file: 标题后缺少合法的状态行" ;;
    esac
  done < <(find "$root" -name '*.md' -type f ! -path "$root/README.md")

  sources=$(awk '
    # BSD awk 的字符串等号遵循 locale 排序规则。用整行正则匹配标题原文。
    /^## / { sources = ($0 ~ /^## 当前事实源$/) }
    sources && /^- / { sub(/^- \[[^]]+\]\(/, ""); sub(/\)$/, ""); print }
  ' "$root/README.md")
  [[ -n "$sources" ]] || fail "$root/README.md: 当前事实源列表为空"
  while IFS= read -r source; do
    require_file "$root/$source"
    [[ "$(plan_status "$root/$source")" == '状态：active' ]] ||
      fail "$root/README.md: 当前事实源须为 active: $source"
  done <<< "$sources"
}

check_adapter_boundary() {
  local from="$1" other="$2" result
  # 只匹配 daemon 内部路径；协议里的同名 vendor 类型及模块说明不构成依赖。
  local base='\b(crate|super|agentdeckd)\s*::\s*'
  local path="$base($other\b|\{[^;]*?\b$other\b)|(?<!:)\b$other\s*::"
  if rg -n -U --type rust --pcre2 "//[^\n]*(*SKIP)(*F)|\"[^\"\n]*\"(*SKIP)(*F)|$path" "agentdeckd/src/$from"; then
    fail "N3: agentdeckd/src/$from 引用了 $other 模块"
  else
    result=$?
    [[ "$result" == 1 ]] || fail "N3: 无法扫描 agentdeckd/src/$from (rg $result)"
  fi
}

require_file AGENTS.md
require_file CLAUDE.md
require_file README.md
require_file NORTH_STAR.md
require_file ARCHITECTURE.md
require_file docs/index.md
require_file docs/AGENT_DIAGNOSTICS.md
require_file docs/QUALITY.md
require_file docs/RUST_BUILD_STORAGE.md
require_file docs/plans/README.md
require_file protocol/SPIKE_FINDINGS.md
require_file protocol/CODEX_VERSION.txt
require_file scripts/verify-offline-tests.sh
require_file .github/workflows/offline-ci.yml

require_link AGENTS.md NORTH_STAR.md
require_link AGENTS.md README.md
require_link AGENTS.md ARCHITECTURE.md
require_link AGENTS.md docs/index.md
require_link AGENTS.md docs/AGENT_DIAGNOSTICS.md
require_link AGENTS.md docs/QUALITY.md
require_link AGENTS.md docs/plans/README.md
require_link AGENTS.md protocol/SPIKE_FINDINGS.md

require_link README.md ARCHITECTURE.md
require_link README.md docs/index.md
require_link README.md docs/QUALITY.md
require_link docs/index.md QUALITY.md
require_link docs/index.md plans/README.md
require_link docs/index.md RUST_BUILD_STORAGE.md
require_link docs/RUST_BUILD_STORAGE.md scripts/clean-rust-artifacts.sh
require_link docs/QUALITY.md scripts/verify-agent-docs.sh
require_link docs/QUALITY.md scripts/verify-offline-tests.sh
require_link docs/QUALITY.md .github/workflows/offline-ci.yml
require_link .github/workflows/offline-ci.yml scripts/verify-offline-tests.sh

check_plans
check_adapter_boundary codex claude_code
check_adapter_boundary claude_code codex

require_link docs/plans/2026-09-22-desktop-history-readonly-implementation.md 'PR #22 重试与键盘导航修复验收'

legacy_tool="g""stack"
legacy_tool_upper="G""STACK"
legacy_owner="garry""tan"
legacy_mcp="mcp__claude-in""-chrome"

require_absent_string "$legacy_tool"
require_absent_string "$legacy_tool_upper"
require_absent_string "~/.claude/skills/$legacy_tool"
require_absent_string "$legacy_owner"
require_absent_string "$legacy_mcp"

printf 'verify-agent-docs: ok\n'
