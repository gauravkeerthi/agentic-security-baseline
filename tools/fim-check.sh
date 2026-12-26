#!/usr/bin/env bash
# fim-check.sh: file-integrity manifest over agent-config paths (C-I4).
#
# Hashes every file under the agent-config paths of every readable user home
# on the host (/Users/* and /home/*), the fleet repo's .git/config and
# .git/hooks, and system launchd/cron/systemd locations. --init writes the
# manifest; --check rebuilds it and reports added / removed / modified files.
#
# Manifest format is shasum's ("<sha256>  <path>"), so regular entries can be
# re-checked with `shasum -a 256 -c`. Symlinks are recorded as
# "link:<target>", unreadable files as "unreadable".
#
# bash 3.2 compatible (macOS default); also runs on Linux.

set -u

usage() {
  cat <<'USAGE'
Usage: fim-check.sh --init|--check [--manifest PATH] [--repo DIR] [--extra PATH]...

  --init           write the manifest
  --check          rebuild and compare; exit 1 on any change
  --manifest PATH  manifest file (default: security/fim-manifest.txt)
  --repo DIR       fleet repo whose .git/config and .git/hooks are covered
  --extra PATH     additional file or directory (repeatable); "~/" expands per user
  -h, --help       this help

Extra paths are also read from patterns/fim-paths.txt next to this tool.
Exit: 0 ok / unchanged, 1 changed or manifest missing, 2 usage error.
USAGE
}

MODE=""
MANIFEST="security/fim-manifest.txt"
REPO=""
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
PATTERN_FILE="$SCRIPT_DIR/../patterns/fim-paths.txt"
TMPD=$(mktemp -d "${TMPDIR:-/tmp}/fim-check.XXXXXX") || exit 2
trap 'rm -rf "$TMPD"' EXIT
EXTRAS="$TMPD/extras"
: > "$EXTRAS"

while [ $# -gt 0 ]; do
  case "$1" in
    --init) MODE=init ;;
    --check) MODE=check ;;
    --manifest) [ $# -ge 2 ] || { usage >&2; exit 2; }; MANIFEST=$2; shift ;;
    --repo) [ $# -ge 2 ] || { usage >&2; exit 2; }; REPO=$2; shift ;;
    --extra) [ $# -ge 2 ] || { usage >&2; exit 2; }; printf '%s\n' "$2" >> "$EXTRAS"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "fim-check: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done
[ -n "$MODE" ] || { usage >&2; exit 2; }

case "$MANIFEST" in "~/"*) MANIFEST="$HOME/${MANIFEST#\~/}" ;; esac
case "$REPO" in "~/"*) REPO="$HOME/${REPO#\~/}" ;; esac

if command -v shasum >/dev/null 2>&1; then
  HASHCMD="shasum -a 256"
elif command -v sha256sum >/dev/null 2>&1; then
  HASHCMD="sha256sum"
else
  echo "fim-check: need shasum or sha256sum" >&2; exit 2
fi

# Per-user agent-config paths, relative to each home.
HOME_PATHS='.claude/settings.json
.claude/settings.local.json
.claude/hooks
.claude/plugins
.mcp.json
.codex
.gemini
.cursor
.config/github-copilot
.copilot
.openclaw
.config/goose
Library/LaunchAgents
.config/systemd/user
.config/autostart
.zshrc
.zprofile
.zshenv
.bashrc
.bash_profile
.profile
.gitconfig
.ssh/authorized_keys'

SYSTEM_PATHS='/Library/LaunchDaemons
/Library/LaunchAgents
/var/spool/cron
/etc/systemd/system'

# Volatile files inside harness dirs (session logs, sqlite journals, model
# caches) would make every check fail, so they are skipped there and only
# there. Plugin and extension code (including plugins/cache) stays covered.
# ponytail: one regex; upgrade to per-harness exclude lists if noise persists.
VOLATILE='/\.(codex|gemini|claude|cursor|copilot|openclaw|config/goose)/(.*/)?((sessions|log|logs|tmp|history|shell-snapshots|todos|statsig|telemetry)/|[^/]*(\.log|\.jsonl|\.sqlite|\.sqlite-shm|\.sqlite-wal|\.db|\.db-shm|\.db-wal|cache\.json)$)'

homes() {
  for d in /Users/* /home/*; do
    [ -d "$d" ] && [ -r "$d" ] && [ -x "$d" ] && printf '%s\n' "$d"
  done
}

# Emit every candidate target path, one per line.
targets() {
  local h rel line
  for h in $(homes); do
    printf '%s\n' "$HOME_PATHS" | while IFS= read -r rel; do printf '%s/%s\n' "$h" "$rel"; done
  done
  printf '%s\n' "$SYSTEM_PATHS"
  for line in /etc/cron*; do [ -e "$line" ] && printf '%s\n' "$line"; done
  if [ -n "$REPO" ]; then
    printf '%s/.git/config\n%s/.git/hooks\n' "$REPO" "$REPO"
  fi
  {
    cat "$EXTRAS"
    [ -f "$PATTERN_FILE" ] && grep -v '^[[:space:]]*#' "$PATTERN_FILE" | sed 's/[[:space:]][[:space:]]*#.*$//; s/[[:space:]]*$//' | grep -v '^[[:space:]]*$'
  } | while IFS= read -r line; do
    case "$line" in
      "~/"*) for h in $(homes); do printf '%s/%s\n' "$h" "${line#\~/}"; done ;;
      *) printf '%s\n' "$line" ;;
    esac
  done
}

# Write "<hash>  <path>" lines for every file under the targets to $1.
build_manifest() {
  local out=$1 list="$TMPD/list" reg="$TMPD/regular" p f
  : > "$list"
  targets | while IFS= read -r p; do
    p=${p%/}
    if [ -L "$p" ] || [ -f "$p" ]; then
      printf '%s\n' "$p"
    elif [ -d "$p" ]; then
      find "$p" \( -type f -o -type l \) 2>/dev/null
    fi
  done | grep -Ev "$VOLATILE" | LC_ALL=C sort -u > "$list"
  : > "$reg"
  : > "$out.tmp"
  while IFS= read -r f; do
    if [ -L "$f" ]; then
      printf 'link:%s  %s\n' "$(readlink "$f")" "$f" >> "$out.tmp"
    elif [ -r "$f" ]; then
      printf '%s\n' "$f" >> "$reg"
    else
      printf 'unreadable  %s\n' "$f" >> "$out.tmp"
    fi
  done < "$list"
  if [ -s "$reg" ]; then
    # $HASHCMD is intentionally word-split ("shasum -a 256").
    tr '\n' '\0' < "$reg" | xargs -0 $HASHCMD 2>/dev/null >> "$out.tmp"
  fi
  {
    printf '# fim-check manifest, generated %s on %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$(hostname 2>/dev/null || echo host)"
    LC_ALL=C sort -t ' ' -k3 "$out.tmp"
  } > "$out"
  rm -f "$out.tmp"
}

# "<hash>  <path>" -> "<path>\t<hash>", comments dropped, sorted.
to_tsv() {
  grep -v '^#' "$1" | sed 's/^\([^ ]*\)  \(.*\)$/\2	\1/' | LC_ALL=C sort
}

if [ "$MODE" = init ]; then
  mkdir -p "$(dirname "$MANIFEST")" || exit 2
  build_manifest "$TMPD/new"
  mv "$TMPD/new" "$MANIFEST" || exit 2
  echo "fim-check: wrote $MANIFEST ($(grep -vc '^#' "$MANIFEST") entries)"
  exit 0
fi

if [ ! -f "$MANIFEST" ]; then
  echo "fim-check: no manifest at $MANIFEST (run --init first)"
  exit 1
fi
build_manifest "$TMPD/new"
to_tsv "$MANIFEST" > "$TMPD/old.tsv"
to_tsv "$TMPD/new" > "$TMPD/new.tsv"
awk -F '\t' '
  NR == FNR { old[$1] = $2; next }
  { new[$1] = $2 }
  END {
    for (p in new) { if (!(p in old)) print "added:    " p; else if (old[p] != new[p]) print "modified: " p }
    for (p in old) if (!(p in new)) print "removed:  " p
  }' "$TMPD/old.tsv" "$TMPD/new.tsv" | LC_ALL=C sort > "$TMPD/diff"
if [ -s "$TMPD/diff" ]; then
  cat "$TMPD/diff"
  echo "fim-check: CHANGED ($(wc -l < "$TMPD/diff" | tr -d ' ') path(s))"
  exit 1
fi
echo "fim-check: unchanged ($(grep -vc '^#' "$MANIFEST") entries)"
exit 0
