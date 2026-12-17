#!/bin/sh
# Entry point of the desktop suite's container. The container is privileged,
# because systemd, logind and plexd's kernel WireGuard need it, and Docker then
# hands it every device of the host. A compositor, logind and PipeWire would
# take the host's screen, consoles, input devices and sound card, so this script
# takes them out of the container's own /dev before systemd starts. What the
# container could write of the host's kernel is made read-only for the same
# reason: everything in /sys, and everything in /proc/sys but the settings of
# the container's own network.
#
# Without /dev/tty0, logind knows no virtual consoles: a session on seat0 is
# active as soon as it starts, and loginctl switches between them.
set -eu

cd /dev
for node in *; do
    case "${node}" in
        core|fd|full|mqueue|net|null|ptmx|pts|random|shm|stderr|stdin|stdout|tty|urandom|zero) ;;
        *) rm -rf "${node}" ;;
    esac
done
cd /

# /sys/fs/cgroup is a mount of its own and stays writable: systemd works in the
# container's part of the tree, which is all --cgroupns=private shows of it.
mount -o remount,bind,ro /sys
mount --bind /proc/sys /proc/sys
mount --bind /proc/sys/net /proc/sys/net
mount -o remount,bind,ro /proc/sys
mount --bind /dev/null /proc/sysrq-trigger

exec /sbin/init
