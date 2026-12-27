#!/usr/bin/env bash
# audit.sh: automated checks from checklists/baseline-checklist.md, by control ID.
#
# Prints "PASS|FAIL|WARN|SKIP  C-xx  description  (note)" lines grouped by tier
# and exits 1 if any Tier 0 check fails (WARN never fails). Paths listed (globs,
# relative to the target) in security/audit-ignore.txt are skipped by the C-F1
# bypass-flag grep; security/scan-baseline.txt suppresses known C-D3 findings. Reads only; writes nothing outside a temp dir.
# Run it as the agent's OS user: several checks ask "can the current user write X".
#
# bash 3.2 compatible (macOS default); also runs on Linux.

set -u

usage() {
  cat <<'USAGE'
Usage: audit.sh [--target DIR] [--policy PATH] [--harness NAME] [--knowledge-path PATH]... [--scan-path PATH]...
                [--skip-mcp-verify]

  --target DIR           fleet root (default: parent of this script if it lives in security/, else $PWD)
  --policy PATH          policy file (default: <target>/security/agent-policy.yaml)
  --harness NAME         claude-code | codex | gemini-cli | copilot-cli | openclaw | generic
                         (default: detected from <target>/security/adapters/)
  --knowledge-path PATH  trusted knowledge directory that sync scripts must not write (repeatable; C-H2)
  --scan-path PATH       extra path (relative to the target) for the C-D3 extension scan (repeatable)
  --skip-mcp-verify      do not start MCP servers for the C-D4 definition-hash check
  -h, --help             this help

Exit: 0 no Tier 0 failures, 1 at least one Tier 0 failure, 2 usage error.
USAGE
}

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
TOOLS="$SCRIPT_DIR/tools"
PATTERNS="$SCRIPT_DIR/patterns"
TARGET=""
POLICY=""
HARNESS=""
SKIP_MCP=0
TMPD=$(mktemp -d "${TMPDIR:-/tmp}/asb-audit.XXXXXX") || exit 2
trap 'rm -rf "$TMPD"' EXIT
KNOW="$TMPD/knowledge"
: > "$KNOW"
SCAN_EXTRA="$TMPD/scan_extra"
: > "$SCAN_EXTRA"

while [ $# -gt 0 ]; do
  case "$1" in
    --target) [ $# -ge 2 ] || { usage >&2; exit 2; }; TARGET=$2; shift ;;
    --policy) [ $# -ge 2 ] || { usage >&2; exit 2; }; POLICY=$2; shift ;;
    --harness) [ $# -ge 2 ] || { usage >&2; exit 2; }; HARNESS=$2; shift ;;
    --knowledge-path) [ $# -ge 2 ] || { usage >&2; exit 2; }; printf '%s\n' "$2" >> "$KNOW"; shift ;;
    --scan-path) [ $# -ge 2 ] || { usage >&2; exit 2; }; printf '%s\n' "$2" >> "$SCAN_EXTRA"; shift ;;
    --skip-mcp-verify) SKIP_MCP=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "audit.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

expand_home() { case "$1" in "~/"*) printf '%s\n' "$HOME/${1#\~/}" ;; *) printf '%s\n' "$1" ;; esac; }
if [ -z "$TARGET" ]; then
  if [ "$(basename "$SCRIPT_DIR")" = security ]; then TARGET=$(dirname "$SCRIPT_DIR"); else TARGET=$PWD; fi
fi
TARGET=$(expand_home "$TARGET")
[ -d "$TARGET" ] || { echo "audit.sh: target is not a directory: $TARGET" >&2; exit 2; }
TARGET=$(cd "$TARGET" && pwd)
POLICY=$(expand_home "${POLICY:-$TARGET/security/agent-policy.yaml}")
command -v python3 >/dev/null 2>&1 || { echo "audit.sh: python3 is required" >&2; exit 2; }
if [ -z "$HARNESS" ]; then
  for h in claude-code openai-codex gemini-cli copilot-cli openclaw generic; do
    [ -d "$TARGET/security/adapters/$h" ] && { HARNESS=$h; break; }
  done
fi
[ "$HARNESS" = codex ] && HARNESS=openai-codex
HARNESS=${HARNESS:-none}

T0FAIL=0; NPASS=0; NFAIL=0; NSKIP=0; NWARN=0; TIER=0
res() { # STATUS ID DESCRIPTION [NOTE]
  local note=${4:-}
  printf '%-4s  %-5s  %s%s\n' "$1" "$2" "$3" "${note:+  ($note)}"
  case "$1" in
    PASS) NPASS=$((NPASS + 1)) ;;
    SKIP) NSKIP=$((NSKIP + 1)) ;;
    WARN) NWARN=$((NWARN + 1)) ;;
    *) NFAIL=$((NFAIL + 1)); [ "$TIER" = 0 ] && T0FAIL=$((T0FAIL + 1)) ;;
  esac
}
# py_check ID DESCRIPTION CHECK [ARGS...]: run a _audit_checks.py check and report it.
py_check() {
  local id=$1 desc=$2 out
  shift 2
  out=$(python3 "$TOOLS/_audit_checks.py" "$@" 2>&1 | tail -1)
  case "$out" in PASS*|FAIL*|SKIP*|WARN*) ;; *) out="FAIL	check crashed: $out" ;; esac
  res "${out%%	*}" "$id" "$desc" "${out#*	}"
}
first_lines() { head -3 "$1" | sed "s|$TARGET/||" | tr '\n' ';' | sed 's/;$//'; }
# Ops switchboard: features.X: off turns the matching checks into SKIP, never FAIL.
feature_off() { python3 "$TOOLS/feature.py" "$1" --policy "$POLICY" >/dev/null 2>&1; [ $? -eq 1 ]; }
skip_off() { res SKIP "$1" "$2" "disabled by features.$3"; }

# Launchers, scripts, plists, cron and shell profiles (C-F1, and --settings references for C-F2).
find "$TARGET" \( -name .git -o -name node_modules -o -name __pycache__ -o -name .venv -o -path "$TARGET/security" \) -prune -o \
  -type f \( -name '*.sh' -o -name '*.bash' -o -name '*.zsh' -o -name '*.py' -o -name '*.js' -o -name '*.mjs' -o -name '*.ts' \
  -o -name '*.plist' -o -name '*.service' -o -name '*.timer' -o -name '*.json' -o -name '*.toml' -o -name '*.yaml' -o -name '*.yml' \
  -o -name Makefile -o -name '*.cron' -o -name crontab -o -perm -0100 \) -print 2>/dev/null > "$TMPD/launchers"
for f in "$HOME"/Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist "$HOME/.zshrc" "$HOME/.bashrc" \
         "$HOME/.bash_profile" "$HOME/.zprofile" "$HOME/.profile"; do
  [ -r "$f" ] && printf '%s\n' "$f" >> "$TMPD/launchers"
done
crontab -l > "$TMPD/crontab" 2>/dev/null && printf '%s\n' "$TMPD/crontab" >> "$TMPD/launchers"

# Candidate harness config files.
CLAUDE_MANAGED=""
for f in "/Library/Application Support/ClaudeCode/managed-settings.json" /etc/claude-code/managed-settings.json; do
  [ -f "$f" ] && CLAUDE_MANAGED=$f
done
find "$TARGET" -maxdepth 5 -path '*/node_modules' -prune -o -path '*/.git' -prune -o \
  -type f -path '*/.claude/settings*.json' -print 2>/dev/null > "$TMPD/claude_settings"
[ -f "$HOME/.claude/settings.json" ] && printf '%s\n' "$HOME/.claude/settings.json" >> "$TMPD/claude_settings"
[ -n "$CLAUDE_MANAGED" ] && printf '%s\n' "$CLAUDE_MANAGED" >> "$TMPD/claude_settings"
python3 "$TOOLS/_audit_checks.py" settings-refs "$TARGET" "$TMPD/launchers" >> "$TMPD/claude_settings" 2>/dev/null
sort -u "$TMPD/claude_settings" -o "$TMPD/claude_settings"
CLAUDE_FILES=()
while IFS= read -r f; do CLAUDE_FILES+=("$f"); done < "$TMPD/claude_settings"
claude_check() { # ID DESC CHECK
  if [ ${#CLAUDE_FILES[@]} -eq 0 ]; then res FAIL "$1" "$2" "no Claude Code settings files found"; return; fi
  py_check "$1" "$2" "$3" "${CLAUDE_FILES[@]}"
}
MCP_CONFIGS=()
for f in "$TARGET/.mcp.json" "$TARGET/.cursor/mcp.json" "$TARGET/.vscode/mcp.json" "$HOME/.cursor/mcp.json" \
         "$HOME/.gemini/settings.json" "$HOME/.copilot/mcp-config.json" "$HOME/.claude.json" "$HOME/.codex/config.toml"; do
  [ -f "$f" ] && MCP_CONFIGS+=("$f")
done
EXT_DIRS=()
# C-D3 scope: extension and agent-config locations, not the whole fleet tree.
for p in .claude .codex .gemini .cursor .github/copilot skills AGENTS.md CLAUDE.md .mcp.json; do
  [ -e "$TARGET/$p" ] && EXT_DIRS+=("$p")
done
while IFS= read -r p; do
  [ -e "$TARGET/$p" ] && EXT_DIRS+=("$p")
done < "$SCAN_EXTRA"
POLICY_OK=0
python3 "$TOOLS/_policy.py" validate "$POLICY" > "$TMPD/policy_validate" 2>&1 && POLICY_OK=1
policy_check() { # ID DESC CHECK [ARGS...]
  if [ "$POLICY_OK" -ne 1 ]; then res FAIL "$1" "$2" "policy does not load: $(tail -1 "$TMPD/policy_validate")"; return; fi
  local id=$1 desc=$2 check=$3; shift 3
  py_check "$id" "$desc" "$check" "$POLICY" "$@"
}

echo "agentic-security-baseline audit"
echo "target:  $TARGET"
echo "policy:  $POLICY"
echo "harness: $HARNESS"
echo "user:    $(id -un)"
grep '^warning:' "$TMPD/policy_validate" 2>/dev/null | sed 's/^/policy  /'
echo
echo "== Tier 0 =="
TIER=0

# C-F1: bypass flags in launchers, scripts, aliases, scheduled jobs.
py_check C-F1 "no permission-bypass flags in launchers, scripts, aliases or scheduled jobs" \
  bypass "$TARGET" "$POLICY" "$PATTERNS/bypass-flags.txt" "$TMPD/launchers"

# C-F2: hook wired, policy valid, exact-match rules.
case "$HARNESS" in
  claude-code) claude_check C-F2 "fail-closed PreToolUse policy hook wired (Claude Code)" claude-hook ;;
  openai-codex|copilot-cli)
    found=""
    for f in "$HOME/.codex/config.toml" "$TARGET/.codex/config.toml" "$TARGET"/.github/hooks/*.json "$HOME"/.copilot/hooks/*.json; do
      [ -f "$f" ] && grep -q 'hook-wrapper.py\|policy-hook.py' "$f" 2>/dev/null && found=$f
    done
    if [ -n "$found" ]; then res PASS C-F2 "policy hook wired ($HARNESS)" "$found"
    else res FAIL C-F2 "policy hook wired ($HARNESS)" "no config references hook-wrapper.py"; fi ;;
  gemini-cli)
    found=$(grep -l 'Gemini CLI policy for agent' /etc/gemini-cli/policies/*.toml "/Library/Application Support/GeminiCli/policies"/*.toml "$HOME"/.gemini/policies/*.toml 2>/dev/null | head -1)
    if [ -n "$found" ]; then res PASS C-F2 "generated policy-engine rules installed (Gemini CLI)" "$found"
    else res FAIL C-F2 "generated policy-engine rules installed (Gemini CLI)" "none found in known policy dirs; verify by hand"; fi ;;
  openclaw) res SKIP C-F2 "policy hook wired" "OpenClaw has no general pre-tool hook; check the exec allow list by hand" ;;
  *) res SKIP C-F2 "policy hook wired" "no harness adapter detected; pass --harness, or confirm your loop calls decide()" ;;
esac
if [ "$POLICY_OK" -eq 1 ]; then res PASS C-F2 "policy file parses and validates" "$(cut -d: -f3- < "$TMPD/policy_validate" | sed 's/^ //')"
else res FAIL C-F2 "policy file parses and validates" "$(tail -1 "$TMPD/policy_validate")"; fi
policy_check C-F2 "command rules are exact-match (anchored, no prefix wildcards)" policy-exact

# C-F4: config-path deny and ownership.
policy_check C-F4 "hook denies writes to config paths (config-paths pattern file)" policy-config-coverage "$TARGET"
OWN_FILES=("$TOOLS/policy-hook.py" "$POLICY")
[ ${#CLAUDE_FILES[@]} -gt 0 ] && OWN_FILES+=("${CLAUDE_FILES[@]}")
py_check C-F4 "settings and hook files not writable by this user, or managed tier present" ownership "$HARNESS" \
  "$([ -n "$CLAUDE_MANAGED" ] && echo 1 || echo 0)" "${OWN_FILES[@]}"

# C-G4: credential read-deny; secrets in MCP configs and argv.
if [ "$POLICY_OK" -eq 1 ]; then
  if [ ${#CLAUDE_FILES[@]} -gt 0 ]; then
    py_check C-G4 "every file tool denied on credential paths" policy-cred-coverage "$POLICY" "$TARGET" "$HARNESS" "${CLAUDE_FILES[@]}"
  else
    py_check C-G4 "every file tool denied on credential paths" policy-cred-coverage "$POLICY" "$TARGET" "$HARNESS"
  fi
else
  res FAIL C-G4 "every file tool denied on credential paths" "policy does not load"
fi
if [ ${#MCP_CONFIGS[@]} -gt 0 ]; then
  py_check C-G4 "no secrets in MCP config files" mcp-secrets "${MCP_CONFIGS[@]}"
else
  res SKIP C-G4 "no secrets in MCP config files" "no MCP config files found"
fi
ps -axo pid=,command= 2>/dev/null > "$TMPD/ps" || ps -eo pid=,args= > "$TMPD/ps" 2>/dev/null
out=$(python3 "$TOOLS/_audit_checks.py" argv-secrets < "$TMPD/ps" | tail -1)
res "${out%%	*}" C-G4 "no secrets in process command lines" "${out#*	}"

# C-D2: lockfile, pins, auto-update.
if feature_off lockfile; then
  skip_off C-D2 "extension lockfile exists and verifies" lockfile
elif [ -f "$TARGET/security/extensions.lock.json" ]; then
  if python3 "$TOOLS/lockfile.py" verify --root "$TARGET" --allow-unpinned > "$TMPD/lock" 2>&1; then
    res PASS C-D2 "extension lockfile exists and verifies" "$(tail -1 "$TMPD/lock")"
  else
    res FAIL C-D2 "extension lockfile exists and verifies" "$(grep -v '^unpinned' "$TMPD/lock" | head -3 | tr '\n' ';')"
  fi
else
  res FAIL C-D2 "extension lockfile exists and verifies" "no security/extensions.lock.json (run lockfile.py generate)"
fi
pins_bad=""; pins_n=0
for f in "${MCP_CONFIGS[@]+"${MCP_CONFIGS[@]}"}"; do
  case "$f" in *.json) ;; *) continue ;; esac
  pins_n=$((pins_n + 1))
  python3 "$TOOLS/lockfile.py" check-pins --root "$TARGET" --mcp-config "$f" > "$TMPD/pins" 2>&1 || pins_bad="$pins_bad $(grep '^unpinned' "$TMPD/pins" | head -2 | tr '\n' ';')"
done
if feature_off lockfile; then skip_off C-D2 "no @latest, floating or unpinned MCP entries" lockfile
elif [ "$pins_n" -eq 0 ]; then res SKIP C-D2 "no @latest, floating or unpinned MCP entries" "no JSON MCP configs found"
elif [ -n "$pins_bad" ]; then res FAIL C-D2 "no @latest, floating or unpinned MCP entries" "$pins_bad"
else res PASS C-D2 "no @latest, floating or unpinned MCP entries" "$pins_n config(s)"; fi
if [ "$HARNESS" = claude-code ]; then
  AU=("${CLAUDE_FILES[@]+"${CLAUDE_FILES[@]}"}")
  [ -f "$HOME/.claude/plugins/known_marketplaces.json" ] && AU+=("$HOME/.claude/plugins/known_marketplaces.json")
  if [ ${#AU[@]} -gt 0 ]; then py_check C-D2 "marketplace and plugin auto-update disabled" claude-autoupdate "${AU[@]}"
  else res PASS C-D2 "marketplace and plugin auto-update disabled" "no marketplaces configured"; fi
else
  res SKIP C-D2 "marketplace and plugin auto-update disabled" "not exposed for harness '$HARNESS'; check by hand"
fi

# C-D3: scanner clean on extension dirs.
if feature_off scanner_gate; then
  skip_off C-D3 "extension scanner clean at high severity" scanner_gate
elif [ ${#EXT_DIRS[@]} -gt 0 ]; then
  BASELINE=()
  [ -f "$TARGET/security/scan-baseline.txt" ] && BASELINE=(--baseline security/scan-baseline.txt)
  # Run from the fleet root with relative paths so baseline entries match.
  if (cd "$TARGET" && python3 "$TOOLS/scan-extension.py" --fail-on high ${BASELINE[@]+"${BASELINE[@]}"} "${EXT_DIRS[@]}") > "$TMPD/scan" 2>&1; then
    res PASS C-D3 "extension scanner clean at high severity" "$(tail -1 "$TMPD/scan")"
  else
    res FAIL C-D3 "extension scanner clean at high severity" "$(tail -1 "$TMPD/scan"); triage with tools/scan-extension.py, then record accepted findings from the fleet root with --write-baseline security/scan-baseline.txt"
  fi
else
  res SKIP C-D3 "extension scanner clean at high severity" "no extension paths under target"
fi

# C-B4: listeners on non-loopback interfaces. FAIL only for agent children or processes under the target.
py_check C-B4 "nothing started by an agent listens on a non-loopback interface" listeners "$TARGET"

echo
echo "== Tier 1 =="
TIER=1
policy_check C-A1 "every agent declares three legs; none holds all three ungated" policy-legs
policy_check C-C1 "no exfil-service hosts in send_to lists" policy-domains
if feature_off egress_proxy; then skip_off C-C1 "egress proxy enforces send_to" egress_proxy
else res SKIP C-C1 "egress proxy enforces send_to" "check the proxy (adapters/proxy) is running for each agent by hand"; fi
case "$HARNESS" in
  claude-code) claude_check C-B1 "harness sandbox enabled, required, .git write-denied" claude-sandbox ;;
  openai-codex)
    if [ -f "$HOME/.codex/config.toml" ] && grep -q 'danger-full-access' "$HOME/.codex/config.toml"; then
      res FAIL C-B1 "harness sandbox enabled" "danger-full-access in ~/.codex/config.toml"
    else res PASS C-B1 "harness sandbox enabled" "Codex sandbox is on by default; no danger-full-access found"; fi ;;
  *) res SKIP C-B1 "harness sandbox enabled, required" "not checkable for harness '$HARNESS'" ;;
esac

# C-B2: per-user launchd entries for the fleet.
if [ "$(uname -s)" = Darwin ]; then
  grep -l "$TARGET" "$HOME"/Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist 2>/dev/null > "$TMPD/plists"
  if [ ! -s "$TMPD/plists" ]; then
    res SKIP C-B2 "unattended agents run as their own non-admin user" "no launchd plist references $TARGET"
  else
    bad=""
    while IFS= read -r p; do
      case "$p" in
        /Library/LaunchDaemons/*) u=$(plutil -extract UserName raw "$p" 2>/dev/null || echo root) ;;
        *) u=$(id -un) ;;
      esac
      if [ "$u" = root ] || id -Gn "$u" 2>/dev/null | tr ' ' '\n' | grep -qx admin; then bad="$bad $(basename "$p")=$u"; fi
    done < "$TMPD/plists"
    if [ -n "$bad" ]; then res FAIL C-B2 "unattended agents run as their own non-admin user" "admin or root:$bad"
    else res PASS C-B2 "unattended agents run as their own non-admin user" "$(wc -l < "$TMPD/plists" | tr -d ' ') plist(s)"; fi
  fi
else
  res SKIP C-B2 "unattended agents run as their own non-admin user" "launchd check is macOS-only; inspect systemd units by hand"
fi

# C-H2: sync scripts must not write into trusted knowledge paths.
if [ -s "$KNOW" ]; then
  find "$TARGET" \( -name .git -o -name node_modules -o -path "$TARGET/security" \) -prune -o -type f \
    \( -iname '*sync*' -o -iname '*fetch*' -o -iname '*import*' -o -iname '*ingest*' -o -iname '*pull*' \) -print 2>/dev/null > "$TMPD/sync"
  : > "$TMPD/sync_hits"
  while IFS= read -r k; do
    [ -s "$TMPD/sync" ] && tr '\n' '\0' < "$TMPD/sync" | xargs -0 grep -lF "$k" 2>/dev/null >> "$TMPD/sync_hits"
  done < "$KNOW"
  if [ -s "$TMPD/sync_hits" ]; then res FAIL C-H2 "no sync script writes into the trusted knowledge zone" "$(sort -u "$TMPD/sync_hits" > "$TMPD/s2"; first_lines "$TMPD/s2")"
  else res PASS C-H2 "no sync script writes into the trusted knowledge zone" "$(wc -l < "$TMPD/sync" | tr -d ' ') sync-like script(s) checked"; fi
else
  res SKIP C-H2 "no sync script writes into the trusted knowledge zone" "pass --knowledge-path DIR"
fi

# C-D4: MCP tool definitions hashed and verified.
if [ ! -f "$TARGET/.mcp.json" ]; then
  res SKIP C-D4 "MCP tool definitions hashed and verified" "no $TARGET/.mcp.json"
elif [ ! -f "$TARGET/security/mcp-defs.lock.json" ]; then
  res FAIL C-D4 "MCP tool definitions hashed and verified" "no security/mcp-defs.lock.json (run mcp-defs-hash.py record)"
elif [ "$SKIP_MCP" -eq 1 ]; then
  res SKIP C-D4 "MCP tool definitions hashed and verified" "lock present; verify skipped (--skip-mcp-verify)"
elif (cd "$TARGET" && python3 "$TOOLS/mcp-defs-hash.py" verify > "$TMPD/mcp" 2>&1); then
  res PASS C-D4 "MCP tool definitions hashed and verified" "$(tail -1 "$TMPD/mcp")"
else
  res FAIL C-D4 "MCP tool definitions hashed and verified" "$(grep '^FAIL' "$TMPD/mcp" | head -2 | tr '\n' ';')"
fi

# C-D5: managed tier.
case "$HARNESS" in
  claude-code)
    if [ -n "$CLAUDE_MANAGED" ]; then py_check C-D5 "harness settings in the managed tier" claude-managed "$CLAUDE_MANAGED"
    else res FAIL C-D5 "harness settings in the managed tier" "no managed tier: install adapters/claude-code/managed-settings.fragment.json as root-owned /Library/Application Support/ClaudeCode/managed-settings.json (Linux: /etc/claude-code/managed-settings.json)"; fi ;;
  *) res SKIP C-D5 "harness settings in the managed or admin tier" "not checkable for harness '$HARNESS'" ;;
esac

# C-C3, C-I1, C-F3: git asks, audit log location, ask list.
policy_check C-C3 "hook asks (or denies) on git push and git remote add" policy-git
policy_check C-I1 "decision log not writable by this user (or append-only)" audit-log
policy_check C-F3 "irreversible actions route to a human via the hook's ask list" policy-ask

# C-I4: integrity manifest.
FIM="$TARGET/security/fim-manifest.txt"
if [ ! -f "$FIM" ]; then
  res FAIL C-I4 "integrity manifest over agent-config paths exists and checks clean" "no $FIM (run tools/fim-check.sh --init --manifest $FIM --repo $TARGET)"
elif bash "$TOOLS/fim-check.sh" --check --manifest "$FIM" --repo "$TARGET" > "$TMPD/fim" 2>&1; then
  res PASS C-I4 "integrity manifest over agent-config paths exists and checks clean" "$(tail -1 "$TMPD/fim")"
else
  res FAIL C-I4 "integrity manifest over agent-config paths exists and checks clean" "$(tail -1 "$TMPD/fim"); first: $(head -1 "$TMPD/fim")"
fi

echo
echo "$NPASS passed, $NFAIL failed, $NWARN warnings, $NSKIP skipped. Tier 0 failures: $T0FAIL."
echo "Items marked (human) in checklists/baseline-checklist.md still need a person."
[ "$T0FAIL" -eq 0 ] || exit 1
exit 0
