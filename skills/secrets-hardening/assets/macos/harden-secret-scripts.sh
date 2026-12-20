#!/bin/bash
# harden-secret-scripts.sh — install the secret readers where only root can change them.
#
#   harden-secret-scripts.sh --verify          report (no sudo)
#   sudo harden-secret-scripts.sh --apply      copy the readers to $DEST, root:wheel, not user-writable
#   sudo harden-secret-scripts.sh --undo       remove $DEST
#
# Why outside the repo: macOS will not let you rename a root-owned bin/, but it will let you
# rename the repo directory above it (or any user-owned ancestor) and rebuild the same path with
# a shadow bin/secret - tested. A lock is only as strong as the weakest directory on the path to
# it, so the readers live in $DEST and --verify checks every ancestor up to /.
# Put $DEST FIRST on PATH so a writable directory can never shadow a reader's name.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"            # repo bin/ holding the sources
DEST="${SECRET_BIN_DEST:-/usr/local/libexec/secret-store}"
# Every file that reads the store or calls a reader. Add each new one here.
FILES=(secret secret-run.allow)

die() { echo "$*" >&2; exit 1; }

user_writable() {   # 0 if anyone but root can change $1
    local owner mode
    owner=$(stat -f %Su "$1"); mode=$(stat -f %Lp "$1")
    [[ "$owner" != root ]] && return 0
    (( (8#$mode & 8#022) != 0 )) && return 0
    # ACL entries can grant write despite the mode bits
    ls -lde "$1" | grep -qE '^ *[0-9]+: .*allow .*(write|append|delete|add_file|add_subdirectory)' && return 0
    return 1
}

verify() {
    local bad=0 p
    [[ -d "$DEST" ]] || { echo "NOT INSTALLED  $DEST"; return 1; }
    p="$DEST"
    while :; do
        if user_writable "$p"; then echo "WRITABLE       $p"; bad=1; else echo "PROTECTED      $p"; fi
        [[ "$p" == / ]] && break
        p=$(dirname "$p")
    done
    for f in "${FILES[@]}"; do
        [[ -e "$DEST/$f" ]] || { echo "MISSING        $DEST/$f"; continue; }
        if user_writable "$DEST/$f"; then echo "WRITABLE       $DEST/$f"; bad=1; else echo "PROTECTED      $DEST/$f"; fi
    done
    case ":$PATH:" in
        *":$DEST:"*) [[ "${PATH%%:*}" == "$DEST" ]] || echo "NOTE           $DEST is on PATH but not first" ;;
        *) echo "NOTE           $DEST is not on PATH" ;;
    esac
    return $bad
}

case "${1:-}" in
    --verify) verify ;;
    --apply)
        [[ $EUID -eq 0 ]] || die "Run with sudo: if a normal shell could apply it, a normal shell could undo it."
        install -d -o root -g wheel -m 755 "$DEST"
        for f in "${FILES[@]}"; do
            [[ -e "$SRC/$f" ]] || { echo "skip (absent)  $SRC/$f"; continue; }
            mode=644; [[ -x "$SRC/$f" ]] && mode=755
            install -o root -g wheel -m "$mode" "$SRC/$f" "$DEST/$f"
        done
        verify ;;
    --undo)
        [[ $EUID -eq 0 ]] || die "Run with sudo."
        rm -rf "$DEST"; echo "Removed $DEST" ;;
    *) sed -n '2,12p' "$0" >&2; exit 2 ;;
esac
