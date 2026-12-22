#!/bin/sh
# Stands in for curl: reads the config on stdin, keeps it, and answers as
# Telegram would. FAKE_TELEGRAM picks the mood; FAKE_CURL_LOG is where the
# configs go, one file a call.
config=$(cat)
if [ -n "${FAKE_CURL_LOG:-}" ]; then
  printf '%s\n' "$config" >> "$FAKE_CURL_LOG"
fi
say() { printf '%s\nhoneypot-http %s\n' "$1" "$2"; }
case "${FAKE_TELEGRAM:-ok}" in
  offline) echo "curl: (6) Could not resolve host: api.telegram.org"; say "" 000; exit 6 ;;
  revoked) say '{"ok":false,"error_code":401,"description":"Unauthorized"}' 401; exit 0 ;;
esac
case "$config" in
  */getMe*) say '{"ok":true,"result":{"id":1,"is_bot":true,"username":"my_honey_bot"}}' 200 ;;
  */getUpdates*)
    if [ -n "${FAKE_START_FILE:-}" ] && [ -s "$FAKE_START_FILE" ]; then
      say "{\"ok\":true,\"result\":[{\"update_id\":5,\"message\":{\"chat\":{\"id\":42,\"type\":\"private\"},\"from\":{\"first_name\":\"Sam\"},\"text\":\"/start $(cat "$FAKE_START_FILE")\"}}]}" 200
    else
      sleep 1
      say '{"ok":true,"result":[]}' 200
    fi ;;
  *) say '{"ok":true,"result":{"message_id":9}}' 200 ;;
esac
