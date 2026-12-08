#!/bin/sh
set -eu
case "$1" in
  --version) echo '2.1.304 (Claude Code)'; exit 0 ;;
  auth) [ "$2" = status ] || exit 1; echo '{"loggedIn":true}'; exit 0 ;;
  --print) ;;
  *) exit 2 ;;
esac

count=0
while IFS= read -r frame; do
  case "$frame" in
    *'"type":"user"'*)
      cat <<'JSON'
{"type":"control_request","request_id":"persistable","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"ls"},"permission_suggestions":[{"type":"setMode","mode":"acceptEdits","destination":"session"}]}}
{"type":"control_request","request_id":"once","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"pwd"}}}
JSON
      ;;
    *'"type":"control_response"'*)
      printf '%s\n' "$frame" >> "$AGENTDECK_DATA_DIR/decisions.jsonl"
      count=$((count + 1))
      if [ "$count" -eq 2 ]; then
        echo '{"type":"result","subtype":"success","is_error":false}'
      fi ;;
    *'"type":"control_request"'*)
      case "$frame" in
        *'"subtype":"initialize"'*) ;;
        *'"subtype":"set_permission_mode"'*)
          case "$frame" in
            *'"mode":"plan"'*) ;;
            *) exit 3 ;;
          esac ;;
        *) exit 3 ;;
      esac
      id=$(printf '%s' "$frame" | sed -n 's/.*"request_id":"\([^"]*\)".*/\1/p')
      printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":{}}}\n' "$id" ;;
    *) exit 3 ;;
  esac
done
