#!/usr/bin/env bash
# Phase 8 parser robustness (docs/MEDIA_DESIGN.md §13 item 8): the media targets of
# scripts/fuzz.sh, for SECS seconds each (default 600).
exec "$(dirname "$0")/fuzz.sh" "${SECS:-600}" imeta onion_url blossom_http
