#!/usr/bin/env bash
# scripts/recon/_lib.sh — shared helpers for every phase script.
#
# Source this at the top of any phase script:
#   . "$(dirname "$0")/_lib.sh"
#
# Provides:
#   log INFO|WARN|ERR <msg>         — structured timestamped logging
#   require_target                  — exit 2 if $TARGET is empty
#   ensure_scope <target>           — exit 3 if scope_guard refuses
#   tool_check <tool> [<tool>...]   — WARN missing tools, exit 4 if none usable
#   out_dir <phase>                 — echo a per-phase output dir under
#                                     $RECONFORGE_OUTPUT_DIR/$TARGET/$DATESTAMP/
#   anew_or_tee <path>              — pipe filter: dedupe if anew present, else tee
#
# Environment knobs (override in settings.json or shell):
#   RECONFORGE_OUTPUT_DIR  default ~/Documents/ResearchVault/03-Research/Recon
#   THREADS                default 10
#   RATE_LIMIT_RPS         default 50
#   WORDLIST_DIR           default /usr/share/seclists
#   RESOLVERS_FILE         default ~/wordlists/resolvers.txt
#   SCOPE_FILE             path to a JSON scope file. REQUIRED for any phase
#                          that calls ensure_scope: if absent, ensure_scope
#                          fails closed (exit 3) rather than running unscoped.

set -o pipefail

RECONFORGE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

: "${RECONFORGE_OUTPUT_DIR:=$HOME/Documents/ResearchVault/03-Research/Recon}"
: "${THREADS:=10}"
: "${RATE_LIMIT_RPS:=50}"
: "${WORDLIST_DIR:=/usr/share/seclists}"
: "${RESOLVERS_FILE:=$HOME/wordlists/resolvers.txt}"
: "${DATESTAMP:=$(date +%Y-%m-%d-%H%M)}"
: "${SCOPE_FILE:=}"

# Locate Python interpreter for scope_guard.py (Linux python3 or fallback python).
_rf_python() {
    if command -v python3 >/dev/null 2>&1; then
        echo "python3"
    elif command -v python >/dev/null 2>&1; then
        echo "python"
    else
        echo ""
    fi
}

# ── logging ──────────────────────────────────────────────────────
log() {
    local level="$1"; shift
    local ts
    ts=$(date '+%H:%M:%S')
    printf '[%s][%-4s][%s] %s\n' "$ts" "$level" "${PHASE:-recon}" "$*" >&2
}

# ── argument + scope gates ───────────────────────────────────────
require_target() {
    if [ -z "${TARGET:-}" ]; then
        log ERR "TARGET is required. Usage: TARGET=example.com $0"
        exit 2
    fi
}

ensure_scope() {
    local target="${1:-$TARGET}"
    # Fail closed: no scope file means no active phases. A missing or unreadable
    # SCOPE_FILE is a hard refusal (exit 3), not a warning — an unscoped active
    # run is exactly what loses a program. Set SCOPE_FILE to a scopes/*.json.
    if [ -z "$SCOPE_FILE" ] || [ ! -f "$SCOPE_FILE" ]; then
        log ERR "no SCOPE_FILE set (or file missing) — refusing to touch $target"
        log ERR "point SCOPE_FILE at a scope JSON; active phases will not run unscoped"
        exit 3
    fi
    local py
    py="$(_rf_python)"
    if [ -n "$py" ] && [ -f "$RECONFORGE_ROOT/scope_guard.py" ]; then
        local result rc
        result=$("$py" "$RECONFORGE_ROOT/scope_guard.py" check "$target" --program "$SCOPE_FILE" 2>/dev/null)
        rc=$?
        if [ "$rc" -eq 0 ]; then
            log INFO "scope: $target IN-SCOPE"
            return 0
        else
            log ERR "scope: $target OUT-OF-SCOPE — refusing"
            [ -n "$result" ] && log ERR "scope_guard said: $result"
            exit 3
        fi
    elif command -v hacker-scoper >/dev/null 2>&1; then
        echo "$target" | hacker-scoper -f - -s "$SCOPE_FILE" >/dev/null 2>&1 || {
            log ERR "scope: $target OUT-OF-SCOPE (hacker-scoper)"
            exit 3
        }
        log INFO "scope: $target IN-SCOPE (hacker-scoper)"
    else
        log ERR "no scope checker available (python3/scope_guard.py missing) — failing closed"
        exit 3
    fi
}

# Filter a newline-delimited host/URL file through scope_guard.py. Fails closed
# (exit 3) if SCOPE_FILE or scope_guard.py is unavailable.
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
    if [ ! -f "$src" ]; then
        : > "$dst"
        return 0
    fi
    local tmp="${dst}.scope_tmp"
    "$py" "$RECONFORGE_ROOT/scope_guard.py" filter --program "$SCOPE_FILE" < "$src" > "$tmp" || {
        rm -f "$tmp"
        log ERR "filter_scope_file: scope_guard filter failed — refusing"
        exit 3
    }
    mv "$tmp" "$dst"
}

# Emit '-H' header args from SCOPE_FILE into a caller-provided array name.
# Usage: local hdrs=(); program_header_args hdrs; httpx "${hdrs[@]}" ...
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

# ── tool availability ────────────────────────────────────────────
tool_check() {
    local missing=()
    local available=()
    for t in "$@"; do
        if command -v "$t" >/dev/null 2>&1; then
            available+=("$t")
        else
            missing+=("$t")
        fi
    done
    if [ ${#missing[@]} -gt 0 ]; then
        log WARN "missing tools (skipping): ${missing[*]}"
    fi
    if [ ${#available[@]} -eq 0 ]; then
        log ERR "no required tool available; abort"
        return 4
    fi
    # Echo available tools so callers can iterate
    printf '%s\n' "${available[@]}"
    return 0
}

# ── output paths ─────────────────────────────────────────────────
out_dir() {
    local phase="${1:-misc}"
    local d="$RECONFORGE_OUTPUT_DIR/$TARGET/$DATESTAMP/$phase"
    mkdir -p "$d"
    echo "$d"
}

# ── dedupe helper ────────────────────────────────────────────────
anew_or_tee() {
    local path="$1"
    if command -v anew >/dev/null 2>&1; then
        anew "$path"
    else
        tee -a "$path"
    fi
}
