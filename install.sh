#!/usr/bin/env bash
# install.sh: install or upgrade the agentic security baseline into a fleet.
#
# Copies tools/, patterns/, checklists/, audit.sh, the policy example and the
# chosen harness adapter into <target>/security/. Creates
# <target>/security/agent-policy.yaml from the example only if it is missing.
# Records what it installed (path + sha256) in <target>/security/.install-manifest;
# on re-run, a file whose on-disk hash differs from the recorded hash was edited
# locally and is skipped, everything else is upgraded. Never touches harness
# config; prints the adapter's wiring steps instead. Idempotent.
#
# bash 3.2 compatible (macOS default); also runs on Linux.

set -u

usage() {
  cat <<'USAGE'
Usage: install.sh --target DIR [--harness NAME] [--with-proxy] [--dry-run]

  --target DIR    fleet root; files go to DIR/security/ (DIR must exist)
  --harness NAME  claude-code | codex | gemini-cli | copilot-cli | openclaw | generic | none (default: none)
  --with-proxy    also install adapters/proxy (optional read-only-web mitmproxy addon)
  --dry-run       show what would happen, write nothing
  -h, --help      this help

Exit: 0 ok, 2 usage error.
USAGE
}

TARGET=""
HARNESS="none"
DRY=0
PROXY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --target) [ $# -ge 2 ] || { usage >&2; exit 2; }; TARGET=$2; shift ;;
    --harness) [ $# -ge 2 ] || { usage >&2; exit 2; }; HARNESS=$2; shift ;;
    --dry-run) DRY=1 ;;
    --with-proxy) PROXY=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "install.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done
[ -n "$TARGET" ] || { usage >&2; exit 2; }

case "$HARNESS" in
  claude-code|gemini-cli|copilot-cli|openclaw|generic) ADAPTER=$HARNESS ;;
  codex|openai-codex) ADAPTER=openai-codex ;;
  none) ADAPTER="" ;;
  *) echo "install.sh: unknown harness: $HARNESS" >&2; usage >&2; exit 2 ;;
esac

case "$TARGET" in "~/"*) TARGET="$HOME/${TARGET#\~/}" ;; esac
[ -d "$TARGET" ] || { echo "install.sh: target directory does not exist: $TARGET" >&2; exit 2; }
TARGET=$(cd "$TARGET" && pwd)
SRC=$(cd "$(dirname "$0")" && pwd)
[ "$TARGET/security" != "$SRC" ] || { echo "install.sh: refusing to install into the source tree" >&2; exit 2; }
SEC="$TARGET/security"
MANIFEST="$SEC/.install-manifest"

if command -v shasum >/dev/null 2>&1; then
  sha256_of() { shasum -a 256 "$1" | awk '{print $1}'; }
elif command -v sha256sum >/dev/null 2>&1; then
  sha256_of() { sha256sum "$1" | awk '{print $1}'; }
else
  echo "install.sh: need shasum or sha256sum" >&2; exit 2
fi

TMPD=$(mktemp -d "${TMPDIR:-/tmp}/asb-install.XXXXXX") || exit 2
trap 'rm -rf "$TMPD"' EXIT
NEWMAN="$TMPD/manifest"
: > "$NEWMAN"
N_INSTALL=0; N_UPGRADE=0; N_SKIP=0; N_SAME=0

recorded_hash() {
  [ -f "$MANIFEST" ] || return 0
  awk -F '\t' -v p="$1" '$2 == p { print $1; exit }' "$MANIFEST"
}

# install_file SOURCE RELATIVE_DEST
install_file() {
  local src=$1 rel=$2 dest="$SEC/$2" new cur rec
  new=$(sha256_of "$src")
  if [ ! -e "$dest" ]; then
    echo "install  $rel"
    N_INSTALL=$((N_INSTALL + 1))
  else
    cur=$(sha256_of "$dest")
    rec=$(recorded_hash "$rel")
    if [ "$cur" = "$new" ]; then
      N_SAME=$((N_SAME + 1))
      printf '%s\t%s\n' "$new" "$rel" >> "$NEWMAN"
      return 0
    elif [ -n "$rec" ] && [ "$cur" = "$rec" ]; then
      echo "upgrade  $rel"
      N_UPGRADE=$((N_UPGRADE + 1))
    else
      echo "skip     $rel (locally modified, skipped)"
      N_SKIP=$((N_SKIP + 1))
      [ -n "$rec" ] && printf '%s\t%s\n' "$rec" "$rel" >> "$NEWMAN"
      return 0
    fi
  fi
  if [ "$DRY" -eq 0 ]; then
    mkdir -p "$(dirname "$dest")" && cp -p "$src" "$dest" || { echo "install.sh: copy failed: $rel" >&2; exit 2; }
  fi
  printf '%s\t%s\n' "$new" "$rel" >> "$NEWMAN"
}

# install_tree SOURCE_DIR RELATIVE_PREFIX
install_tree() {
  local dir=$1 prefix=$2 f
  [ -d "$dir" ] || return 0
  find "$dir" -type f ! -path '*/__pycache__/*' ! -name '*.pyc' ! -name '.DS_Store' | LC_ALL=C sort > "$TMPD/tree"
  while IFS= read -r f; do
    install_file "$f" "$prefix/${f#$dir/}"
  done < "$TMPD/tree"
}

echo "Installing agentic-security-baseline into $SEC${ADAPTER:+ (adapter: $ADAPTER)}"
[ "$DRY" -eq 1 ] && echo "(dry run: nothing will be written)"
install_tree "$SRC/tools" tools
install_tree "$SRC/patterns" patterns
install_tree "$SRC/checklists" checklists
install_file "$SRC/policy/agent-policy.example.yaml" agent-policy.example.yaml
install_file "$SRC/audit.sh" audit.sh
[ -n "$ADAPTER" ] && install_tree "$SRC/adapters/$ADAPTER" "adapters/$ADAPTER"
[ "$PROXY" -eq 1 ] && install_tree "$SRC/adapters/proxy" "adapters/proxy"

POLICY="$SEC/agent-policy.yaml"
if [ -e "$POLICY" ]; then
  echo "keep     agent-policy.yaml (never overwritten)"
else
  echo "create   agent-policy.yaml (from the example; fleet_root set to $TARGET)"
  if [ "$DRY" -eq 0 ]; then
    awk -v root="$TARGET" '
      BEGIN { gsub(/\x27/, "\x27\x27", root) }
      /^fleet_root:/ && !done { print "fleet_root: \x27" root "\x27   # set by install.sh"; done = 1; next }
      { print }' "$SRC/policy/agent-policy.example.yaml" > "$POLICY" || exit 2
  fi
fi

if [ "$DRY" -eq 0 ]; then
  LC_ALL=C sort -t "$(printf '\t')" -k2 "$NEWMAN" > "$MANIFEST.tmp" && mv "$MANIFEST.tmp" "$MANIFEST" || exit 2
fi

echo
echo "$N_INSTALL installed, $N_UPGRADE upgraded, $N_SKIP locally modified (skipped), $N_SAME unchanged."
[ "$N_SKIP" -gt 0 ] && echo "Merge upstream changes into the skipped files by hand (compare with $SRC)."
echo
echo "Next steps:"
echo "  1. Edit $POLICY (profiles, write roots, tools, egress, caps)."
echo "  2. cd $TARGET && python3 security/tools/lockfile.py generate"
echo "  3. security/audit.sh"
if [ -n "$ADAPTER" ]; then
  echo
  echo "Harness wiring ($ADAPTER). The installer did not change any harness config:"
  echo "--------------------------------------------------------------------------"
  cat "$SRC/adapters/$ADAPTER/README.md"
else
  echo "  No harness adapter installed. See $SRC/adapters/ and re-run with --harness NAME."
fi
exit 0
