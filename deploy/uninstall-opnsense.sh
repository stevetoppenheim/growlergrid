#!/bin/sh
#
# GrowlerGrid uninstaller for OPNsense (FreeBSD). Run as root.
#   sh deploy/uninstall-opnsense.sh          # remove program files, keep config/state/logs
#   sh deploy/uninstall-opnsense.sh --purge  # also delete config, ban state and logs
#
# Afterwards, in the GUI: delete the GrowlerGrid_Block rules, then the alias.
# Suricata and CrowdSec are untouched; they are useful on their own.
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

if service gg-collectord status >/dev/null 2>&1; then
	service gg-collectord stop || true
fi
sysrc -f /etc/rc.conf.d/gg_collectord -x gg_collectord_enable >/dev/null 2>&1 || true
sysrc -x gg_collectord_enable >/dev/null 2>&1 || true      # v1 used /etc/rc.conf
rm -f /etc/rc.conf.d/gg_collectord
rm -f /usr/local/etc/rc.d/gg-collectord
rm -f /usr/local/sbin/gg-collectord.py /usr/local/sbin/growlergrid.py
rm -f /usr/local/sbin/gg-collectord.py.bak-* /usr/local/sbin/growlergrid.py.bak-*
rm -f /usr/local/sbin/__pycache__/growlergrid.*.pyc
if /sbin/pfctl -s Tables 2>/dev/null | grep -qx 'GrowlerGrid_Block'; then
	/sbin/pfctl -q -t GrowlerGrid_Block -T flush || true
fi
if [ ${PURGE} -eq 1 ]; then
	rm -rf /usr/local/etc/growlergrid /var/db/growlergrid /var/log/growlergrid
	echo "GrowlerGrid removed, including config, ban state and logs."
else
	echo "GrowlerGrid program removed. Kept: /usr/local/etc/growlergrid, /var/db/growlergrid, /var/log/growlergrid (use --purge to delete)."
fi
