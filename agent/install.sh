#!/bin/sh
# Install pm-agent from a source checkout. For machines, prefer the .deb package:
#   sh packaging/build-deb.sh && sudo apt install ./dist/pm-agent_*_all.deb
#   sudo ./install.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root: sudo $0" >&2
    exit 1
fi

. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
    ubuntu:22.04 | ubuntu:24.04) ;;
    *) echo "Warning: pm-agent is tested on Ubuntu 22.04 and 24.04 only (this is ${PRETTY_NAME:-unknown})." >&2 ;;
esac

src=$(cd "$(dirname "$0")" && pwd)

# passwd: useradd/usermod/chpasswd/chage; procps: pkill (ending a deleted user's sessions).
if ! python3 -c 'import cryptography' 2>/dev/null || ! command -v pkill >/dev/null || ! command -v chpasswd >/dev/null; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends         python3 python3-cryptography passwd procps
fi

install -d -m 0755 /usr/lib/pm-agent/pm_agent
install -m 0644 "$src"/pm_agent/*.py /usr/lib/pm-agent/pm_agent/
install -m 0755 "$src"/packaging/pm-agent /usr/sbin/pm-agent
install -d -m 0755 /etc/pm-agent
if [ ! -e /etc/pm-agent/agent.conf ]; then
    install -m 0644 "$src"/packaging/agent.conf /etc/pm-agent/agent.conf
fi
install -d -m 0700 /var/lib/pm-agent

if [ -d /etc/systemd/system ]; then
    install -m 0644 "$src"/packaging/pm-agent.service /etc/systemd/system/pm-agent.service
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload
    fi
fi

echo "pm-agent $(/usr/sbin/pm-agent --version | cut -d' ' -f2) installed."
echo "Next: run the enrollment command shown in the password manager (Machines > Add machine)."
