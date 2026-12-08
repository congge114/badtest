#!/bin/sh
set -eu

case "$(uname -s)" in
    Darwin|Linux|FreeBSD|OpenBSD|NetBSD) ;;
    *) printf '%s\n' 'Unsupported OS. On Windows use install.ps1.' >&2; exit 1 ;;
esac

# badtest-ignore: WIN_ENV_HOME (POSIX installer; Windows uses install.ps1)
TARGET=${HOME:?}/.gemini/config/plugins/badtest
SYMLINK=no
FORCE=no
while [ "$#" -gt 0 ]; do
    case "$1" in
        --dir)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                printf '%s\n' '--dir requires a path.' >&2
                exit 2
            fi
            TARGET=$2
            shift ;;
        --symlink) SYMLINK=yes ;;
        --force) FORCE=yes ;;
        --help) printf '%s\n' 'Usage: ./install.sh [--dir PATH] [--symlink] [--force]'; exit 0 ;;
        *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift
done

SOURCE=$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd -P)
if [ ! -f "$SOURCE/plugin.json" ] || [ ! -s "$SOURCE/plugin.json" ]; then
    printf '%s\n' 'Missing or empty bundle plugin.json.' >&2
    exit 1
fi
if ! command -v node >/dev/null 2>&1; then
    printf '%s\n' 'Node.js (>=18) is required to install and run badtest.' >&2
    exit 1
fi
node -e 'const p = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); if (p?.name !== "badtest") throw new Error("Invalid badtest manifest");' "$SOURCE/plugin.json"

case "$TARGET" in /*) ;; *) TARGET=$PWD/$TARGET ;; esac
while [ "${TARGET%/}" != "$TARGET" ]; do TARGET=${TARGET%/}; done
BASE=${TARGET##*/}
case "$BASE" in ''|.|..) printf '%s\n' 'Unsafe target.' >&2; exit 2 ;; esac
PARENT=${TARGET%/*}
PARENT=${PARENT:-/}
mkdir -p -- "$PARENT"
PARENT=$(CDPATH='' cd -P -- "$PARENT" && pwd -P)
TARGET=${PARENT%/}/$BASE
# badtest-ignore: WIN_ENV_HOME (POSIX installer; Windows uses install.ps1)
HOME_PATH=$(CDPATH='' cd -P -- "${HOME:?}" && pwd -P)
case "$TARGET/" in
    "$SOURCE/"*|"$HOME_PATH/") printf '%s\n' 'Unsafe target.' >&2; exit 2 ;;
esac
case "$SOURCE/" in
    "$TARGET/"*) printf '%s\n' 'Target contains the installer bundle.' >&2; exit 2 ;;
esac

if [ -e "$TARGET" ] || [ -L "$TARGET" ]; then
    if [ "$FORCE" != yes ]; then
        printf 'Target already exists: %s\n' "$TARGET" >&2
        exit 1
    fi
fi

STAGE=$(mktemp -d "$PARENT/.badtest-install.XXXXXXXX")
cleanup() {
    if { [ -e "$STAGE/previous" ] || [ -L "$STAGE/previous" ]; } &&
        [ ! -e "$TARGET" ] && [ ! -L "$TARGET" ]; then
        mv -- "$STAGE/previous" "$TARGET" || return 1
    fi
    rm -rf -- "${STAGE:?}"
}
trap cleanup 0
trap 'exit 1' HUP INT TERM

if [ "$SYMLINK" = yes ]; then
    ln -s -- "$SOURCE" "$STAGE/bundle"
else
    mkdir -- "$STAGE/bundle"
    set --
    for item in plugin.json .claude-plugin package.json README.md LICENSE .gitattributes \
        .badtestignore assets agents rules skills install.sh install.ps1 uninstall.sh uninstall.ps1; do
        if [ -e "$SOURCE/$item" ] || [ -L "$SOURCE/$item" ]; then
            set -- "$@" "$item"
        fi
    done
    tar -cf "$STAGE/bundle.tar" -C "$SOURCE" "$@"
    tar -xf "$STAGE/bundle.tar" -C "$STAGE/bundle"
fi
if [ -e "$TARGET" ] || [ -L "$TARGET" ]; then
    if [ "$FORCE" != yes ]; then
        printf 'Target already exists: %s\n' "$TARGET" >&2
        exit 1
    fi
    if [ ! -L "$TARGET" ] && { [ ! -d "$TARGET" ] || [ -L "$TARGET/plugin.json" ] ||
        [ ! -f "$TARGET/plugin.json" ] || ! node -e 'const p = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); if (p?.name !== "badtest") process.exit(1);' "$TARGET/plugin.json"; }; then
        printf 'Refusing to replace target without a valid badtest manifest: %s\n' "$TARGET" >&2
        exit 1
    fi
    mv -- "$TARGET" "$STAGE/previous"
fi
mv -- "$STAGE/bundle" "$TARGET"
printf 'Installed badtest at %s\n' "$TARGET"
