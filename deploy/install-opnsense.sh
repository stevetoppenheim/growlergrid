#!/bin/sh
#
# GrowlerGrid 2.0.0 installer / upgrader for OPNsense (FreeBSD).
#
# Run as root from the unpacked release folder:
#   sh deploy/install-opnsense.sh            # install or upgrade
#   sh deploy/install-opnsense.sh --no-tests # skip the self-test (not advised)
#
# What it does (and nothing else):
#   1. checks it is on FreeBSD/OPNsense, as root, with python3
#   2. runs the unit-test suite on THIS box (refuses to install if it fails)
#   3. copies the engine + daemon to /usr/local/sbin, the rc.d script to
#      /usr/local/etc/rc.d, and creates the config/state/log folders
#   4. keeps an existing config.json; installs the example only if none exists
#   5. validates the config and probes every log source (--check)
#   6. enables the service, and (re)starts it on upgrade
# It never edits firewall rules or aliases: you do that in the GUI (see
# docs/INSTALL-OPNSENSE.md), so nothing changes your rule set behind your back.
set -eu

PY=/usr/local/bin/python3
SBIN=/usr/local/sbin
RCD=/usr/local/etc/rc.d
ETC=/usr/local/etc/growlergrid
CFG=${ETC}/config.json
RUN_TESTS=1

for arg in "$@"; do
	case "${arg}" in
	--no-tests) RUN_TESTS=0 ;;
	-h|--help) sed -n '2,20p' "$0"; exit 0 ;;
	*) echo "unknown option: ${arg}"; exit 64 ;;
	esac
done

say() { printf '%s\n' "==> $*"; }
die() { printf '%s\n' "ERROR: $*" >&2; exit 1; }

HERE=$(cd "$(dirname "$0")/.." && pwd)

[ "$(uname -s)" = "FreeBSD" ] || die "this installer is for OPNsense/FreeBSD"
[ "$(id -u)" -eq 0 ] || die "run as root"
[ -x "${PY}" ] || die "${PY} not found"
for f in growlergrid.py gg-collectord.py config.example.json deploy/gg-collectord VERSION; do
	[ -f "${HERE}/${f}" ] || die "missing ${f}: run this from the unpacked release folder"
done
VERSION=$(cat "${HERE}/VERSION")
ENGINE_VERSION=$(cd "${HERE}" && "${PY}" -c 'import growlergrid; print(growlergrid.__version__)')
[ "${VERSION}" = "${ENGINE_VERSION}" ] || die "VERSION (${VERSION}) does not match engine (${ENGINE_VERSION})"
say "GrowlerGrid ${VERSION} installer"

if [ "${RUN_TESTS}" -eq 1 ]; then
	say "running the test suite on this box"
	( cd "${HERE}" && "${PY}" -m unittest -q ) || die "tests failed on this box; not installing"
fi

UPGRADE=0
if [ -f "${SBIN}/growlergrid.py" ]; then
	UPGRADE=1
	OLD=$(cd "${SBIN}" && "${PY}" -c 'import growlergrid; print(getattr(growlergrid, "__version__", "1.x"))' 2>/dev/null || echo "unknown")
	say "upgrading from ${OLD}"
	if service gg-collectord status >/dev/null 2>&1; then
		service gg-collectord stop || true
	fi
	cp -p "${SBIN}/growlergrid.py" "${SBIN}/growlergrid.py.bak-${OLD}" 2>/dev/null || true
	cp -p "${SBIN}/gg-collectord.py" "${SBIN}/gg-collectord.py.bak-${OLD}" 2>/dev/null || true
fi

say "installing files"
install -m 0644 -o root -g wheel "${HERE}/growlergrid.py" "${SBIN}/growlergrid.py"
install -m 0755 -o root -g wheel "${HERE}/gg-collectord.py" "${SBIN}/gg-collectord.py"
install -m 0755 -o root -g wheel "${HERE}/deploy/gg-collectord" "${RCD}/gg-collectord"
install -d -m 0750 -o root -g wheel "${ETC}" /var/db/growlergrid /var/log/growlergrid
install -m 0644 -o root -g wheel "${HERE}/config.example.json" "${ETC}/config.example.json"
printf '%s\n' "${VERSION}" > "${ETC}/VERSION"
rm -f "${SBIN}"/__pycache__/growlergrid.*.pyc

NEWCFG=0
if [ ! -f "${CFG}" ]; then
	install -m 0640 -o root -g wheel "${HERE}/config.example.json" "${CFG}"
	NEWCFG=1
	say "installed example config at ${CFG}"
fi

say "validating config and probing log sources"
set +e
"${PY}" "${SBIN}/gg-collectord.py" --config "${CFG}" --check
RC=$?
set -e
[ ${RC} -ne 2 ] || die "config is invalid: fix ${CFG} and re-run"

sysrc -f /etc/rc.conf.d/gg_collectord gg_collectord_enable=YES >/dev/null

if [ ${NEWCFG} -eq 1 ]; then
	cat <<EOF

NEXT STEPS (new install):
  1. Edit ${CFG}: put YOUR admin/VPN/monitoring public IPs and your
     upstream DNS/NTP servers in "whitelist"; remove sources you do not have.
  2. In the GUI create the alias and rules (docs/INSTALL-OPNSENSE.md, Part 2).
  3. Re-check:   ${PY} ${SBIN}/gg-collectord.py --config ${CFG} --check
  4. Start:      service gg-collectord start
EOF
else
	service gg-collectord start
	sleep 2
	service gg-collectord status || die "service did not start; see /var/log/growlergrid/decisions.log and syslog"
	say "GrowlerGrid ${VERSION} running"
	if [ ${UPGRADE} -eq 1 ]; then
		cat <<EOF

UPGRADE NOTES (v1 -> v2):
  * Your config and ban table were kept; v1 bans carry over.
  * To get second-level enforcement and state kill, set in ${CFG}:
      "enforce": {"mode": "pfctl", "table": "GrowlerGrid_Block"}
    and change the GrowlerGrid_Block alias type to "External (advanced)"
    (docs/INSTALL-OPNSENSE.md, Part 2). Then: service gg-collectord restart
  * Add the new "auth" and "http" log sources if you have them.
EOF
	fi
fi
[ ${RC} -eq 3 ] && echo "NOTE: one or more log sources are missing or unrecognised (see the --check table above)."
exit 0
