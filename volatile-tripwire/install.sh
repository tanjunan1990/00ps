#!/bin/bash
# volatile-tripwire installer.
#
# Installs the detector as a proper system tool:
#
#   /opt/volatile-tripwire/            the code
#   /usr/local/bin/volatile-tripwire   command on PATH
#   /etc/volatile-tripwire/tripwire.conf   config (preserved on upgrade)
#   /etc/systemd/system/volatile-tripwire.service
#   /etc/logrotate.d/volatile-tripwire
#
# Usage:
#   sudo ./install.sh              install (or upgrade in place)
#   sudo ./install.sh --no-deps    skip apt-get, just install the files
#   sudo ./install.sh --uninstall  remove everything except the logfile
#
# The logfile is never deleted by --uninstall. It is evidence.

set -euo pipefail

PREFIX=/opt/volatile-tripwire
BINLINK=/usr/local/bin/volatile-tripwire
CONFDIR=/etc/volatile-tripwire
UNIT=/etc/systemd/system/volatile-tripwire.service
LOGROTATE=/etc/logrotate.d/volatile-tripwire
SRC="$(cd "$(dirname "$0")" && pwd)"

die() { echo "install.sh: $*" >&2; exit 1; }
say() { echo "  $*"; }

[ "$(id -u)" -eq 0 ] || die "must run as root (sudo $0)"

# --------------------------------------------------------------------------
# uninstall
# --------------------------------------------------------------------------
if [ "${1:-}" = "--uninstall" ]; then
    echo "Removing volatile-tripwire..."
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop volatile-tripwire 2>/dev/null || true
        systemctl disable volatile-tripwire 2>/dev/null || true
    fi
    rm -f "$UNIT" "$LOGROTATE" "$BINLINK"
    rm -rf "$PREFIX"
    command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload || true
    echo
    say "removed. Left in place deliberately:"
    say "  $CONFDIR                      (your configuration)"
    say "  /var/log/volatile-tripwire.log  (evidence -- never deleted by this script)"
    exit 0
fi

# --------------------------------------------------------------------------
# dependencies
# --------------------------------------------------------------------------
echo "==============================================================="
echo " volatile-tripwire installer"
echo "==============================================================="
echo

if [ "${1:-}" != "--no-deps" ]; then
    command -v apt-get >/dev/null 2>&1 || die \
        "this installer targets Debian/Ubuntu (no apt-get found).
  Install bcc for your distribution by hand, then re-run with --no-deps."

    echo "[1/5] installing dependencies"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    # linux-headers-$(uname -r) is what bcc needs to compile at runtime. On
    # Ubuntu's EC2 kernel flavour the exact package sometimes lags, so fall
    # back to the metapackage rather than failing the whole install.
    if ! apt-get install -y -qq bpfcc-tools python3-bpfcc libbpfcc \
            "linux-headers-$(uname -r)"; then
        say "exact headers unavailable; trying metapackages"
        apt-get install -y -qq bpfcc-tools python3-bpfcc libbpfcc || true
        apt-get install -y -qq linux-headers-generic linux-headers-aws || true
    fi
else
    echo "[1/5] skipping dependency install (--no-deps)"
fi

echo "[2/5] verifying bcc is importable by the system python3"
if ! python3 -c "import bcc" 2>/dev/null; then
    die "python3 cannot import bcc even after installing python3-bpfcc.

  python3-bpfcc installs into the SYSTEM python's dist-packages. If this
  shell is inside a virtualenv, leave it and re-run:
      deactivate && sudo ./install.sh --no-deps

  Current interpreter: $(command -v python3)"
fi
say "ok: $(python3 -c 'import bcc,os;print(os.path.dirname(bcc.__file__))')"

# --------------------------------------------------------------------------
# files
# --------------------------------------------------------------------------
echo "[3/5] installing to $PREFIX"
install -d -m 0755 "$PREFIX" "$PREFIX/bpf" "$PREFIX/tripwire" "$PREFIX/tests"
install -m 0755 "$SRC/tripwire.py"  "$PREFIX/tripwire.py"
install -m 0755 "$SRC/selftest.py"  "$PREFIX/selftest.py"
install -m 0755 "$SRC/selftest.sh"  "$PREFIX/selftest.sh"
install -m 0644 "$SRC/bpf/probes.c" "$PREFIX/bpf/probes.c"
install -m 0644 "$SRC/README.md"    "$PREFIX/README.md"
install -m 0644 "$SRC"/tripwire/*.py "$PREFIX/tripwire/"
install -m 0644 "$SRC"/tests/*.py    "$PREFIX/tests/"
install -m 0644 "$SRC/tripwire.conf.example" "$PREFIX/tripwire.conf.example"
ln -sf "$PREFIX/tripwire.py" "$BINLINK"
say "command installed: $BINLINK"

install -d -m 0755 "$CONFDIR"
if [ -f "$CONFDIR/tripwire.conf" ]; then
    say "keeping existing $CONFDIR/tripwire.conf"
else
    install -m 0644 "$SRC/tripwire.conf.example" "$CONFDIR/tripwire.conf"
    say "created $CONFDIR/tripwire.conf from the example"
fi

# --------------------------------------------------------------------------
# service + rotation
# --------------------------------------------------------------------------
echo "[4/5] installing systemd unit and logrotate config"
install -m 0644 "$SRC/packaging/volatile-tripwire.service" "$UNIT"
install -m 0644 "$SRC/packaging/volatile-tripwire.logrotate" "$LOGROTATE"
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    say "systemd unit installed (not started -- see below)"
else
    say "no systemd found; unit written but not registered"
fi

# --------------------------------------------------------------------------
# smoke check
# --------------------------------------------------------------------------
echo "[5/5] checking the memory-extent maths on this kernel"
if EXTENTS="$("$BINLINK" --show-extents 2>&1)"; then
    echo "$EXTENTS" | sed 's/^/      /'
    if echo "$EXTENTS" | grep -q DEGRADED; then
        echo
        say "WARNING: kcore extent derivation degraded on this kernel."
        say "         Every other namespace is unaffected; /proc/kcore coverage"
        say "         will over-report. See the README's limitations section."
    fi
else
    echo "$EXTENTS" | sed 's/^/      /'
    die "the extent check failed -- do not expect the detector to run"
fi

cat <<EOF

===============================================================
 Installed.

   Run it now, in the foreground:
       sudo volatile-tripwire --foreground

   Or start it as a service:
       sudo systemctl enable --now volatile-tripwire
       sudo systemctl status volatile-tripwire

   Read what it has caught:
       sudo volatile-tripwire --tail

   Validate the plumbing end to end (needs the tool running):
       sudo $PREFIX/selftest.sh

   Configuration:  $CONFDIR/tripwire.conf
   Logfile:        /var/log/volatile-tripwire.log
   Uninstall:      sudo $SRC/install.sh --uninstall
===============================================================
EOF
