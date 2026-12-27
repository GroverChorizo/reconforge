#!/usr/bin/env bash
# Phase 6 — katana crawl with JS extraction; hakrawler fallback.

PHASE="06-crawl"
. "$(dirname "$0")/_lib.sh"

require_target
ensure_scope "$TARGET"
OUTDIR=$(out_dir "$PHASE")
ALIVE="$RECONFORGE_OUTPUT_DIR/$TARGET/$DATESTAMP/05-http-probe/alive.txt"

if [ ! -s "$ALIVE" ]; then
    log ERR "no alive hosts at $ALIVE — run 05-http-probe.sh first"
    exit 5
fi

SCOPED_ALIVE="$OUTDIR/scoped_alive.txt"
filter_scope_file "$ALIVE" "$SCOPED_ALIVE"
if [ ! -s "$SCOPED_ALIVE" ]; then
    log WARN "no in-scope alive hosts to crawl"
    : > "$OUTDIR/urls.txt"
    : > "$OUTDIR/js.txt"
    exit 0
fi

URLS="$OUTDIR/urls.txt"
JS="$OUTDIR/js.txt"

if command -v katana >/dev/null 2>&1; then
    log INFO "katana depth=3 (JS-aware + xhr)"
    katana -list "$SCOPED_ALIVE" -silent -nc -jc -kf all -fx -xhr \
        -ef woff,css,png,svg,jpg,woff2,jpeg,gif \
        -d 3 -aff -o "$URLS" 2>/dev/null || true
elif command -v hakrawler >/dev/null 2>&1; then
    log WARN "katana unavailable; hakrawler fallback (less depth)"
    : > "$URLS"
    while read -r host; do
        hakrawler -url "$host" -depth 2 -plain 2>/dev/null >> "$URLS" || true
    done < "$SCOPED_ALIVE"
else
    log ERR "neither katana nor hakrawler installed"
    exit 4
fi

# Filter crawled URLs against scope_guard so off-scope links never propagate.
filter_scope_file "$URLS" "$URLS"

# Extract JS file URLs for Phase 7
grep -E '\.js(\?|$)' "$URLS" 2>/dev/null | sort -u > "$JS" || true
filter_scope_file "$JS" "$JS"

log INFO "Phase 6 done — $(wc -l < "$URLS" 2>/dev/null || echo 0) URLs, $(wc -l < "$JS" 2>/dev/null || echo 0) JS files"
