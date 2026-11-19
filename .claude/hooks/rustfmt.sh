#!/usr/bin/env bash
# PostToolUse(Edit|Write): format the edited Rust file so later exact-match edits line up.
f=$(jq -r '.tool_response.filePath // .tool_input.file_path // empty')
[[ "$f" == *.rs && -f "$f" ]] || exit 0
rustfmt --edition 2024 "$f"
