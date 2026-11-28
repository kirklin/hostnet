#!/bin/sh
# Runs a test program as root, with the directories of the system's own tools in its path. The
# jobs of `.github/workflows/ci.yml` give it to cargo as the runner of the tests that change the
# settings of the machine:
#
#   cargo test --config "target.'cfg(unix)'.runner = '$PWD/scripts/ci/root.sh'" --test host -- --ignored
#
# On Linux the program gets a network namespace of its own, as a container gives it in
# `scripts/linux.ts`: nothing the machine does with its own rules and tables, such as those of a
# container runtime, meets what the tests install, and nothing of the tests reaches the
# machine's network. The namespace has an interface that stands for the machine's own network,
# with a link and with default routes through routers nobody answers for, as the tests expect of
# a machine. The program gets a `/sys` of its own, which shows the interfaces of that namespace,
# and an `/etc` of its own, a copy of the machine's whose file of resolvers the tests write and
# replace.
#
# Where the machine has systemd-resolved and a message bus installed, the namespace gets one of
# each for itself, started as `scripts/linux.ts` starts them: the one the machine runs sees the
# interfaces of the machine, and none of those the tests make. They end with the program. Where
# the machine has not both, the namespace has neither: the ones the machine runs are out of its
# reach, and the tests find a host that systemd-resolved does not run on.

set -eu

path="/sbin:/usr/sbin:/bin:/usr/bin:/usr/pkg/sbin:/usr/pkg/bin:/usr/local/sbin:/usr/local/bin:$PATH"
if [ "$(id -u)" = 0 ]; then
    root="env"
else
    root="sudo env"
fi

if [ "$(uname -s)" = Linux ]; then
    # shellcheck disable=SC2016
    exec $root "PATH=$path" unshare --net --mount sh -c '
        set -e
        mount -t sysfs sysfs /sys
        own="$(mktemp -d)"
        cp -a /etc "$own/etc"
        mount --bind "$own/etc" /etc
        rm -f /etc/resolv.conf
        printf "nameserver 192.0.2.53\n" > /etc/resolv.conf
        sysctl -q -w \
            net.ipv6.conf.all.disable_ipv6=0 \
            net.ipv6.conf.default.disable_ipv6=0 \
            net.ipv4.ip_forward=1 \
            net.ipv6.conf.all.forwarding=1 \
            net.ipv4.conf.all.rp_filter=0 \
            net.ipv4.conf.default.rp_filter=0
        ip link set lo up
        ip link add uplink type veth peer name uplink-far
        ip link set uplink up
        ip link set uplink-far up
        ip address add 10.97.250.1/24 dev uplink
        ip -6 address add fd97:250::1/64 dev uplink nodad
        ip route add default via 10.97.250.2 dev uplink
        ip -6 route add default via fd97:250::2 dev uplink
        started=""
        resolved=""
        for program in /lib/systemd/systemd-resolved /usr/lib/systemd/systemd-resolved; do
            if [ -x "$program" ]; then resolved="$program"; fi
        done
        # The directories of the message bus and of systemd-resolved are empty ones of the
        # namespace, whether or not it gets the two for itself.
        mkdir -p /run/dbus /run/systemd/resolve
        mount -t tmpfs -o mode=0755 tmpfs /run/dbus
        mount -t tmpfs -o mode=0755 tmpfs /run/systemd/resolve
        if [ -n "$resolved" ] && command -v dbus-daemon > /dev/null && id systemd-resolve > /dev/null 2>&1; then
            # The directory systemd-resolved keeps its files in belongs to the user it runs as.
            chown systemd-resolve:systemd-resolve /run/systemd/resolve
            # Each is there once it answers: the bus by its socket, systemd-resolved on the bus.
            waited() {
                tries=0
                until "$@" > /dev/null 2>&1; do
                    tries=$((tries + 1))
                    if [ "$tries" -gt 100 ]; then
                        echo "the message bus and systemd-resolved did not start in the namespace of the tests" >&2
                        kill $started
                        exit 1
                    fi
                    sleep 0.1
                done
            }
            dbus-daemon --system --nofork --nopidfile 2> /dev/null &
            started="$!"
            waited test -S /run/dbus/system_bus_socket
            "$resolved" 2> /dev/null &
            started="$started $!"
            waited resolvectl status
        fi
        "$@" && status=0 || status=$?
        if [ -n "$started" ]; then kill $started; fi
        rm -rf "$own"
        exit "$status"
    ' sh "$@"
fi

exec $root "PATH=$path" "$@"
