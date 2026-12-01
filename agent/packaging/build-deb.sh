#!/bin/sh
# Build pm-agent_<version>_all.deb from this checkout (needs dpkg-deb, as on any Ubuntu).
#   sh agent/packaging/build-deb.sh [output-dir]      (default: agent/dist)
# Prints the path of the package it wrote.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$here/dist}
version=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$here/pm_agent/__init__.py")
[ -n "$version" ] || { echo "Cannot read the version from pm_agent/__init__.py" >&2; exit 1; }

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 0755 "$root"
install -d -m 0755 "$root/DEBIAN" "$root/usr/lib/pm-agent/pm_agent" "$root/usr/sbin" \
    "$root/usr/lib/systemd/system" "$root/etc/pm-agent" "$root/usr/share/doc/pm-agent"
install -m 0644 "$here"/pm_agent/*.py "$root/usr/lib/pm-agent/pm_agent/"
install -m 0755 "$here/packaging/pm-agent" "$root/usr/sbin/pm-agent"
install -m 0644 "$here/packaging/pm-agent.service" "$root/usr/lib/systemd/system/pm-agent.service"
install -m 0644 "$here/packaging/agent.conf" "$root/etc/pm-agent/agent.conf"
install -m 0644 "$here/packaging/debian/README" "$root/usr/share/doc/pm-agent/README"
for script in postinst prerm postrm; do
    install -m 0755 "$here/packaging/debian/$script" "$root/DEBIAN/$script"
done
# The local safety settings are the admin's: upgrades never overwrite a changed agent.conf.
echo /etc/pm-agent/agent.conf > "$root/DEBIAN/conffiles"
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
sed -e "s/@VERSION@/$version/" -e "s/@SIZE@/$size/" "$here/packaging/debian/control" > "$root/DEBIAN/control"

mkdir -p "$out"
deb="$out/pm-agent_${version}_all.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb" >/dev/null
echo "$deb"
