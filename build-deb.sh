#!/bin/sh
# Builds <package>_<version>_<arch>.deb in this folder from the release
# binaries for the device. Needs dpkg-deb (`brew install dpkg` on a Mac).
#
#   cargo build --release --target aarch64-unknown-linux-musl && ./build-deb.sh
set -eu
cd "$(dirname "$0")"
field() { sed -n "s/^$1: //p" DEBIAN/control; }
app=$(field Package)
bin=${CARGO_TARGET_DIR:-target}/aarch64-unknown-linux-musl/release
for b in "$app" "$app-helper"; do
  [ -x "$bin/$b" ] || { echo "build first: cargo build --release --target aarch64-unknown-linux-musl" >&2; exit 1; }
done
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 0755 "$root"  # mktemp makes it 0700, and the deb's ./ would carry that

share=$root/usr/share/APPLaunch
doc=$root/usr/share/doc/$app
units=$root/usr/lib/systemd/system
install -d "$root/DEBIAN" "$share/applications" "$share/bin" "$share/share/images" \
  "$doc" "$units" "$root/usr/lib/$app"
install -m 0644 DEBIAN/control "$root/DEBIAN/control"
install -m 0755 DEBIAN/postinst DEBIAN/prerm "$root/DEBIAN/"
install -m 0644 "$app.desktop" "$share/applications/"
install -m 0755 "$bin/$app" "$share/bin/$app"
install -m 0644 icon.png "$share/share/images/$app.png"
install -m 0755 "$bin/$app-helper" "$root/usr/lib/$app/helper"
install -m 0644 packaging/$app-helper.socket packaging/$app-helper.service "$units/"
install -m 0644 LICENSE "$doc/copyright"
# The SDK and the crates come with their licences.
install -m 0644 gh0st-app-NOTICES.txt NOTICES.txt "$doc/"

dpkg-deb --root-owner-group --build "$root" "${app}_$(field Version)_$(field Architecture).deb"
