#!/bin/sh
# Stands in for sudo and systemctl: SSH runs while FAKE_SSH/on exists.
echo "$*" >> "$FAKE_SSH/calls"
[ ! -e "$FAKE_SSH/refuse" ] || exit 1
case "$*" in
  *"systemctl stop ssh") rm -f "$FAKE_SSH/on" ;;
  *"systemctl start ssh") touch "$FAKE_SSH/on" ;;
esac
