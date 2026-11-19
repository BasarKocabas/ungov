#!/usr/bin/env bash
# PreToolUse(Edit|Write|Bash): refuse tool input that carries a nostr secret key (R-10, INV-3).
# Matches a full bech32 nsec only, so prose that mentions "nsec" passes.
if jq -c '.tool_input' | grep -qE 'nsec1[02-9ac-hj-np-z]{58}'; then
  jq -n '{hookSpecificOutput: {hookEventName: "PreToolUse", permissionDecision: "deny",
    permissionDecisionReason: "Input contains a nostr secret key (nsec1…). R-10/INV-3: never write or log secret keys; read them from a 0600 file instead."}}'
fi
exit 0
