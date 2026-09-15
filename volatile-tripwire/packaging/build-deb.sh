#!/bin/bash
# Build a .deb of volatile-tripwire.
#
# Run this ON the Ubuntu box (it needs dpkg-deb). The resulting package can be
# installed with apt, which resolves the bcc dependency for you:
#
#     ./packaging/build-deb.sh
#     sudo apt install ./volatile-tripwire_<version>_all.deb
#
# Installing this way is what makes it a genuine system tool rather than a
# directory of scripts: apt owns the files, `apt remove` cleans them up, the
# dependency on python3-bpfcc is declared rather than documented, and the
# config in /etc is a registered conffile so your edits survive upgrades.
#
# FHS note: the .deb installs the command to /usr/bin, because /usr/local is
# reserved for things the local administrator installs by hand. install.sh --
# which IS a by-hand install -- uses /usr/local/bin. That difference is
# deliberate, not an inconsistency.

set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(python3 -c "import re,sys; \
    print(re.search(r'__version__ = \"([^\"]+)\"', \
    open('$SRC/tripwire/__init__.py').read()).group(1))")"
ARCH=all
PKG="volatile-tripwire_${VERSION}_${ARCH}"
BUILD="$(mktemp -d)"
trap 'rm -rf "$BUILD"' EXIT

command -v dpkg-deb >/dev/null 2>&1 || {
    echo "build-deb.sh: dpkg-deb not found -- run this on the Debian/Ubuntu target" >&2
    exit 1
}

echo "building $PKG ..."

# ---- payload --------------------------------------------------------------
install -d -m 0755 \
    "$BUILD/DEBIAN" \
    "$BUILD/opt/volatile-tripwire/bpf" \
    "$BUILD/opt/volatile-tripwire/tripwire" \
    "$BUILD/opt/volatile-tripwire/tests" \
    "$BUILD/usr/bin" \
    "$BUILD/etc/volatile-tripwire" \
    "$BUILD/etc/logrotate.d" \
    "$BUILD/lib/systemd/system" \
    "$BUILD/usr/share/doc/volatile-tripwire"

install -m 0755 "$SRC/tripwire.py"  "$BUILD/opt/volatile-tripwire/tripwire.py"
install -m 0755 "$SRC/selftest.py"  "$BUILD/opt/volatile-tripwire/selftest.py"
install -m 0755 "$SRC/selftest.sh"  "$BUILD/opt/volatile-tripwire/selftest.sh"
install -m 0644 "$SRC/bpf/probes.c" "$BUILD/opt/volatile-tripwire/bpf/probes.c"
install -m 0644 "$SRC"/tripwire/*.py "$BUILD/opt/volatile-tripwire/tripwire/"
install -m 0644 "$SRC"/tests/*.py    "$BUILD/opt/volatile-tripwire/tests/"
install -m 0644 "$SRC/tripwire.conf.example" \
                "$BUILD/opt/volatile-tripwire/tripwire.conf.example"
install -m 0644 "$SRC/README.md" "$BUILD/usr/share/doc/volatile-tripwire/README.md"

ln -s /opt/volatile-tripwire/tripwire.py "$BUILD/usr/bin/volatile-tripwire"

install -m 0644 "$SRC/tripwire.conf.example" \
                "$BUILD/etc/volatile-tripwire/tripwire.conf"
install -m 0644 "$SRC/packaging/volatile-tripwire.logrotate" \
                "$BUILD/etc/logrotate.d/volatile-tripwire"
sed 's|/usr/local/bin/volatile-tripwire|/usr/bin/volatile-tripwire|' \
    "$SRC/packaging/volatile-tripwire.service" \
    > "$BUILD/lib/systemd/system/volatile-tripwire.service"
chmod 0644 "$BUILD/lib/systemd/system/volatile-tripwire.service"

# ---- metadata -------------------------------------------------------------
INSTALLED_KB=$(du -sk "$BUILD" | cut -f1)

cat > "$BUILD/DEBIAN/control" <<EOF
Package: volatile-tripwire
Version: $VERSION
Section: admin
Priority: optional
Architecture: $ARCH
Depends: python3 (>= 3.6), python3-bpfcc, libbpfcc
Recommends: linux-headers-generic, jq
Installed-Size: $INSTALLED_KB
Maintainer: volatile-tripwire <root@localhost>
Description: Behavioural detector for live volatile-data acquisition
 Detects systematic, near-complete, read-only enumeration of three volatile
 namespaces by a single actor: physical memory, the running process set, and
 network connection state.
 .
 Detection is behavioural and tool-agnostic -- it matches on the structural
 act of acquisition rather than on process names or tool signatures, and
 attributes evidence to a whole process lineage so that a collector script
 driving short-lived children is seen as one actor.
 .
 The response is log-only and non-destructive. This is a proof of concept.
EOF

# Registering the config as a conffile is what makes your edits survive an
# upgrade: dpkg will prompt rather than silently overwrite.
echo "/etc/volatile-tripwire/tripwire.conf" > "$BUILD/DEBIAN/conffiles"

cat > "$BUILD/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
    fi

    # bcc compiles its C at runtime and needs headers for the RUNNING kernel.
    # The exact package name is kernel-specific and cannot be declared as a
    # dependency, so check and warn rather than pretend.
    if [ ! -d "/lib/modules/$(uname -r)/build" ] && \
       [ ! -e /sys/kernel/btf/vmlinux ]; then
        echo "volatile-tripwire: WARNING -- no kernel headers and no BTF found." >&2
        echo "  Install them before starting the service:" >&2
        echo "      sudo apt install linux-headers-$(uname -r)" >&2
    fi

    cat <<'MSG'

volatile-tripwire installed. It is NOT started automatically -- it runs as
root and loads eBPF programs, so starting it is left as your decision.

    sudo volatile-tripwire --foreground        run it now, watch it work
    sudo systemctl enable --now volatile-tripwire    run it as a service
    sudo volatile-tripwire --tail              read what it has caught
    sudo volatile-tripwire --show-extents      check the memory maths first

Config:  /etc/volatile-tripwire/tripwire.conf
Logfile: /var/log/volatile-tripwire.log

MSG
fi
exit 0
EOF

cat > "$BUILD/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop volatile-tripwire 2>/dev/null || true
    systemctl disable volatile-tripwire 2>/dev/null || true
fi
exit 0
EOF

cat > "$BUILD/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi
# The logfile is deliberately never removed, not even on purge. It is evidence.
if [ "$1" = "purge" ] && [ -f /var/log/volatile-tripwire.log ]; then
    echo "volatile-tripwire: /var/log/volatile-tripwire.log left in place (evidence)." >&2
fi
# Python may have left bytecode next to the sources.
rm -rf /opt/volatile-tripwire/tripwire/__pycache__ \
       /opt/volatile-tripwire/tests/__pycache__ 2>/dev/null || true
rmdir /opt/volatile-tripwire/tripwire /opt/volatile-tripwire/tests \
      /opt/volatile-tripwire/bpf /opt/volatile-tripwire 2>/dev/null || true
exit 0
EOF

chmod 0755 "$BUILD/DEBIAN/postinst" "$BUILD/DEBIAN/prerm" "$BUILD/DEBIAN/postrm"

# ---- build ----------------------------------------------------------------
dpkg-deb --build --root-owner-group "$BUILD" "$SRC/${PKG}.deb" >/dev/null
echo
echo "built: $SRC/${PKG}.deb"
echo
dpkg-deb --info "$SRC/${PKG}.deb" | sed 's/^/  /'
echo "install with:"
echo "    sudo apt install $SRC/${PKG}.deb"
