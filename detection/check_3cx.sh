#!/bin/bash
# check_3cx.sh: is the RankStank trojan (2023 3CX Desktop App supply-chain attack) on this Mac?
#
# Read-only. It runs nothing it finds and changes nothing; it only reads file names, version
# numbers and file contents.
#
#   bash check_3cx.sh                      # checks this Mac
#   bash check_3cx.sh /path/to/file ...    # also scans these files or folders
#
# Exit status: 0 = nothing found, 1 = problems found.
#
# It looks in the same places as Apple's own remover (XProtectRemediatorRankStank):
#   - libffmpeg.dylib inside "3CX Desktop App.app", and any other file with that name
#   - ~/Library/Application Support/3CX Desktop App/.main_storage and UpdateAgent
# and adds a version check of the installed 3CX app.

HERE="$(cd "$(dirname "$0")" && pwd)"
RULES="$HERE/rankstank.yar"
APP_NAME="3CX Desktop App"
SUPPORT="$HOME/Library/Application Support/$APP_NAME"
# macOS builds reported as trojanized (Huntress, March 2023).
BAD_VERSIONS="18.11.1213 18.12.402 18.12.407 18.12.416"
problems=0

if [ -t 1 ]; then R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'; else R= G= Y= B= N=; fi
ok()   { echo "  ${G}OK${N}    $*"; }
bad()  { echo "  ${R}FOUND${N} $*"; problems=$((problems + 1)); }
note() { echo "  ${Y}NOTE${N}  $*"; }

have_yara=0
if command -v yara >/dev/null && [ -f "$RULES" ]; then have_yara=1; fi

# Is this file a Mach-O (thin or universal)?
is_macho() {
    case "$(head -c 4 "$1" 2>/dev/null | xxd -p)" in
        cffaedfe|cafebabe|cafebabf) return 0 ;;
    esac
    return 1
}

# Scan one file. Prints the reason and returns 0 if it looks like RankStank.
scan_file() {
    local f="$1" hits n=0 s
    [ -f "$f" ] && [ -r "$f" ] || return 1
    if [ "$have_yara" = 1 ]; then
        hits="$(yara "$RULES" "$f" 2>/dev/null | awk '{print $1}' | tr '\n' ' ')"
        [ -n "$hits" ] && { echo "yara: $hits"; return 0; }
        return 1
    fi
    # No yara: count the plain-text indicators instead (same idea as the first rule).
    is_macho "$f" || return 1
    for s in '_run_avcodec' '%s/.main_storage' '%s/UpdateAgent' '.session-lock'; do
        LC_ALL=C grep -aqF -- "$s" "$f" 2>/dev/null && n=$((n + 1))
    done
    [ "$n" -ge 2 ] && { echo "$n of 4 RankStank strings"; return 0; }
    return 1
}

# ------------------------------------------------------------------------------------------
echo "${B}1. 3CX Desktop App${N}"
apps="$( { [ -d "/Applications/$APP_NAME.app" ] && echo "/Applications/$APP_NAME.app"
           [ -d "$HOME/Applications/$APP_NAME.app" ] && echo "$HOME/Applications/$APP_NAME.app"
           mdfind "kMDItemFSName == '$APP_NAME.app'" 2>/dev/null; } | sort -u)"
if [ -z "$apps" ]; then
    ok "3CX Desktop App is not installed"
else
    while IFS= read -r app; do
        [ -z "$app" ] && continue
        ver="$(defaults read "$app/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null)"
        hit=0
        for v in $BAD_VERSIONS; do [ "$ver" = "$v" ] && hit=1; done
        if [ "$hit" = 1 ]; then
            bad "$app is version $ver, one of the trojanized builds"
        else
            ok "$app is version ${ver:-unknown}, not one of the trojanized builds"
        fi
    done <<<"$apps"
fi

# ------------------------------------------------------------------------------------------
echo
echo "${B}2. Files the trojan leaves behind${N}"
left=0
for f in "$SUPPORT/.main_storage" "$SUPPORT/UpdateAgent"; do
    if [ -e "$f" ]; then bad "leftover: $f"; left=1; fi
done
[ "$left" = 0 ] && ok "no .main_storage or UpdateAgent in $SUPPORT"

# ------------------------------------------------------------------------------------------
echo
echo "${B}3. libffmpeg.dylib files${N}"
[ "$have_yara" = 1 ] || note "yara not installed: using a simpler built-in string check"
libs="$( { while IFS= read -r app; do
               [ -n "$app" ] && echo "$app/Contents/Frameworks/Electron Framework.framework/Versions/A/Libraries/libffmpeg.dylib"
           done <<<"$apps"
           mdfind "kMDItemDisplayName == 'libffmpeg.dylib'" 2>/dev/null
           # Spotlight does not look inside app bundles, so search those directly.
           find /Applications "$HOME/Applications" -name libffmpeg.dylib -type f 2>/dev/null; } | sort -u)"
count=0; flagged=0
while IFS= read -r lib; do
    [ -f "$lib" ] || continue
    count=$((count + 1))
    if why="$(scan_file "$lib")"; then
        bad "trojanized: $lib ($why)"
        flagged=1
    fi
done <<<"$libs"
[ "$flagged" = 0 ] && ok "checked $count libffmpeg.dylib file(s), none match"

# ------------------------------------------------------------------------------------------
if [ "$#" -gt 0 ]; then
    echo
    echo "${B}4. Extra paths${N}"
    for target in "$@"; do
        if [ ! -e "$target" ]; then note "no such path: $target"; continue; fi
        n=0; f_hit=0
        while IFS= read -r f; do
            n=$((n + 1))
            if why="$(scan_file "$f")"; then bad "match: $f ($why)"; f_hit=1; fi
        done < <(find "$target" -type f 2>/dev/null)
        [ "$f_hit" = 0 ] && ok "$target: $n file(s), none match"
    done
fi

# ------------------------------------------------------------------------------------------
echo
echo "${B}Apple's built-in remover${N}"
XP=/Library/Apple/System/Library/CoreServices/XProtect.app
if [ -x "$XP/Contents/MacOS/XProtectRemediatorRankStank" ]; then
    ok "XProtect Remediator has its RankStank module (XProtect $(defaults read "$XP/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null))"
else
    note "XProtect Remediator's RankStank module is not on this Mac (older macOS, or XProtect not updated)"
fi

# ------------------------------------------------------------------------------------------
echo
if [ "$problems" = 0 ]; then
    echo "${G}${B}Nothing found.${N}"
    exit 0
fi
echo "${R}${B}$problems problem(s) found.${N} What to do:"
echo "  1. Quit 3CX Desktop App and disconnect this Mac from the network."
echo "  2. Tell whoever looks after IT security for you. This trojan was used to steal data, so"
echo "     passwords and keys used on this Mac should be treated as exposed and changed from"
echo "     another device."
echo "  3. Remove 3CX Desktop App and the files listed above, then install a current version"
echo "     from 3cx.com if you still need it."
exit 1
