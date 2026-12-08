#!/bin/sh
set -eu

case "$(uname -s)" in
    Darwin|Linux|FreeBSD|OpenBSD|NetBSD) ;;
    *) printf '%s\n' 'Unsupported OS. On Windows use uninstall.ps1.' >&2; exit 1 ;;
esac
# badtest-ignore: WIN_ENV_HOME (POSIX installer; Windows uses uninstall.ps1)
TARGET=${HOME:?}/.gemini/config/plugins/badtest
while [ "$#" -gt 0 ]; do
    case "$1" in
        --dir)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                printf '%s\n' '--dir requires a path.' >&2
                exit 2
            fi
            TARGET=$2
            shift ;;
        --help) printf '%s\n' 'Usage: ./uninstall.sh [--dir PATH]'; exit 0 ;;
        *) printf 'Unknown option: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift
done

case "$TARGET" in /*) ;; *) TARGET=$PWD/$TARGET ;; esac
while [ "${TARGET%/}" != "$TARGET" ]; do TARGET=${TARGET%/}; done
BASE=${TARGET##*/}
case "$BASE" in ''|.|..) printf '%s\n' 'Unsafe target.' >&2; exit 2 ;; esac
PARENT=${TARGET%/*}
PARENT=${PARENT:-/}
if [ ! -d "$PARENT" ]; then exit 0; fi
PARENT=$(CDPATH='' cd -P -- "$PARENT" && pwd -P)
TARGET=${PARENT%/}/$BASE
# badtest-ignore: WIN_ENV_HOME (POSIX installer; Windows uses uninstall.ps1)
HOME_PATH=$(CDPATH='' cd -P -- "${HOME:?}" && pwd -P)
if [ "$TARGET" = "$HOME_PATH" ]; then
    printf '%s\n' 'Refusing to remove the home directory.' >&2
    exit 2
fi
if [ ! -L "$TARGET" ] && [ ! -e "$TARGET" ]; then exit 0; fi
if [ ! -L "$TARGET" ]; then
    if ! command -v node >/dev/null 2>&1; then
        printf '%s\n' 'Node.js (>=18) is required to verify the installed badtest manifest.' >&2
        exit 1
    fi
    if [ ! -d "$TARGET" ] || [ -L "$TARGET/plugin.json" ] || [ ! -f "$TARGET/plugin.json" ] ||
        ! node -e 'const p = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); if (p?.name !== "badtest") process.exit(1);' "$TARGET/plugin.json"; then
        printf 'Refusing to remove target without a valid badtest manifest: %s\n' "$TARGET" >&2
        exit 1
    fi
fi
rm -rf -- "${TARGET:?}"
printf 'Removed badtest from %s\n' "$TARGET"
