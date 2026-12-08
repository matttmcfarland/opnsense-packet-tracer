#!/bin/sh
# Copy packet-tracer to ~/bin on the firewall. Needs a shell user in the wheel group (no root).
#   PT_FIREWALL=admin@192.168.1.1 ./deploy.sh
set -e
FW="${PT_FIREWALL:-$(cat "${XDG_CONFIG_HOME:-$HOME/.config}/packet-tracer/firewall" 2>/dev/null)}"
[ -n "$FW" ] || { echo "set PT_FIREWALL=user@firewall, or put user@firewall in ~/.config/packet-tracer/firewall" >&2; exit 2; }
cd "$(dirname "$0")"
python3 -m py_compile packet-tracer
ssh "$FW" 'mkdir -p ~/bin'
scp -q packet-tracer "$FW:bin/packet-tracer"
ssh "$FW" 'chmod 755 ~/bin/packet-tracer && ~/bin/packet-tracer --version'
echo "deployed to $FW:bin/packet-tracer"
