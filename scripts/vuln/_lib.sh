#!/usr/bin/env bash
# scripts/vuln/_lib.sh — shared helpers for per-vuln-class playbooks.
#
# Symlinked behavior with scripts/recon/_lib.sh — same env knobs, plus a
# few vuln-specific ones (BLIND_XSS_URL, INTERACTSH_URL, AUTH_A/AUTH_B).

set -o pipefail

RECONFORGE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

: "${RECONFORGE_OUTPUT_DIR:=$HOME/Documents/ResearchVault/03-Research/Recon}"
: "${THREADS:=10}"
: "${RATE_LIMIT_RPS:=50}"
: "${DATESTAMP:=$(date +%Y-%m-%d-%H%M)}"
: "${SCOPE_FILE:=}"

_rf_python() {
    if command -v python3 >/dev/null 2>&1; then
        echo "python3"
    elif command -v python >/dev/null 2>&1; then
        echo "python"
    else
        echo ""
    fi
}

log() {
    local level="$1"; shift
    local ts
    ts=$(date '+%H:%M:%S')
    printf '[%s][%-4s][%s] %s\n' "$ts" "$level" "${PHASE:-vuln}" "$*" >&2
}

require_target() {
    if [ -z "${TARGET:-}" ]; then
        log ERR "TARGET required (root domain or specific URL)"
        exit 2
    fi
}

ensure_scope() {
    local target="${1:-$TARGET}"
    # Fail closed: vuln-class playbooks are active by definition — no scope file
    # means no run. (Matches scripts/recon/_lib.sh.)
    if [ -z "$SCOPE_FILE" ] || [ ! -f "$SCOPE_FILE" ]; then
        log ERR "no SCOPE_FILE set (or file missing) — refusing to touch $target"
        exit 3
    fi
    local py
    py="$(_rf_python)"
    if [ -n "$py" ] && [ -f "$RECONFORGE_ROOT/scope_guard.py" ]; then
        if "$py" "$RECONFORGE_ROOT/scope_guard.py" check "$target" --program "$SCOPE_FILE" >/dev/null 2>&1; then
            log INFO "scope: $target IN-SCOPE"
            return 0
        else
            log ERR "scope: $target OUT-OF-SCOPE — refusing"
            exit 3
        fi
    else
        log ERR "no scope checker available (python3/scope_guard.py missing) — failing closed"
        exit 3
    fi
}

filter_scope_file() {
    local src="$1" dst="$2"
    if [ -z "$SCOPE_FILE" ] || [ ! -f "$SCOPE_FILE" ]; then
        log ERR "filter_scope_file: SCOPE_FILE missing — refusing"
        exit 3
    fi
    local py
    py="$(_rf_python)"
    if [ -z "$py" ] || [ ! -f "$RECONFORGE_ROOT/scope_guard.py" ]; then
        log ERR "filter_scope_file: python3/scope_guard.py missing — failing closed"
        exit 3
    fi
    [ ! -f "$src" ] && { : > "$dst"; return 0; }
    local tmp="${dst}.scope_tmp"
    "$py" "$RECONFORGE_ROOT/scope_guard.py" filter --program "$SCOPE_FILE" < "$src" > "$tmp" || {
        rm -f "$tmp"
        exit 3
    }
    mv "$tmp" "$dst"
}

program_header_args() {
    local -n _out_arr="$1"
    _out_arr=()
    [ -z "$SCOPE_FILE" ] || [ ! -f "$SCOPE_FILE" ] && return 0
    local py
    py="$(_rf_python)"
    [ -z "$py" ] || [ ! -f "$RECONFORGE_ROOT/scope_guard.py" ] && return 0
    local line
    while IFS= read -r line; do
        line="${line%$'\r'}"
        [ -n "$line" ] && _out_arr+=(-H "$line")
    done < <("$py" "$RECONFORGE_ROOT/scope_guard.py" headers --program "$SCOPE_FILE" 2>/dev/null || true)
}

out_dir() {
    local phase="${1:-vuln}"
    local d="$RECONFORGE_OUTPUT_DIR/$TARGET/$DATESTAMP/vuln/$phase"
    mkdir -p "$d"
    echo "$d"
}

# Resolve URL list from a previous recon run (the URLS env var wins if set).
resolve_urls_input() {
    if [ -n "${URLS:-}" ] && [ -f "$URLS" ]; then
        echo "$URLS"; return
    fi
    local candidates=(
        "$RECONFORGE_OUTPUT_DIR/$TARGET/$DATESTAMP/06-crawl/urls.txt"
        "$RECONFORGE_OUTPUT_DIR/$TARGET/$DATESTAMP/09-archive-urls/archive-urls.txt"
    )
    for c in "${candidates[@]}"; do
        [ -s "$c" ] && { echo "$c"; return; }
    done
    echo ""
}
