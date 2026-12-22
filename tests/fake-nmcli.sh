#!/bin/sh
# Stands in for nmcli: one profile, kept as two files in FAKE_NM.
d=$FAKE_NM
echo "$*" >> "$d/calls"
case "$*" in
  *CON-UUID*) echo 11111111-2222-3333-4444-555555555555 ;;
  "-g ipv4.dhcp-hostname "*) cat "$d/name" ;;
  "-g ipv4.dhcp-send-hostname "*) cat "$d/send" ;;
  "connection modify "*) echo "$6" > "$d/name"; echo "$8" > "$d/send" ;;
  *reapply*) echo "Connection successfully reapplied to device 'wlan0'." ;;
esac
