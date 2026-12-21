# syntax=docker/dockerfile:1

# Images of the desktop e2e suite. The build context is the repository root, and
# Dockerfile.dockerignore beside this file replaces the root's .dockerignore,
# which leaves out the tests and the units this image needs.
#
#   node   Ubuntu with systemd, logind, GNOME Shell, Xvfb and XFCE, with plexd,
#          its units, the window the pictures show and the gated tests
#   peers  the mock API and the viewer
#   bridge Alpine with relaybridge, the stand-in bridge of the relay phases,
#          and wg, ip, nft and openssl, which also read the node's WireGuard
#          and nftables state from its network namespace

# test.sh passes the Go version of go.mod; the default is for a build by hand.
ARG GO_VERSION=1.27.5
FROM golang:${GO_VERSION}-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -ldflags "-s -w" -o /out/bin/ \
        ./cmd/plexd \
        ./test/e2e/mockapi/cmd/mockapi \
        ./test/e2e/desktop/viewer \
        ./test/e2e/desktop/relaybridge \
        ./test/e2e/desktop/xwindow && \
    go test -c -ldflags "-s -w" -o /out/tests/ ./internal/desktop/... ./internal/tunnel ./cmd/plexd/cmd

FROM gcr.io/distroless/static-debian12 AS peers
COPY --from=build /out/bin/mockapi /out/bin/viewer /usr/local/bin/

# The node image has neither wg nor nft, so this image reads the node's state
# as well, from a container in the node's network namespace. openssl derives
# the edge PSK of the bridge's wg0, as the systemd suite's mesh setup does.
FROM alpine:3.22 AS bridge
RUN apk add --no-cache wireguard-tools iproute2 nftables openssl
COPY --from=build /out/bin/relaybridge /usr/local/bin/

FROM ubuntu:26.04 AS node
ENV DEBIAN_FRONTEND=noninteractive
# gnome-shell brings gjs, GTK 4 and Python along, and no Xwayland, so an X
# client of the suite can only be one of an Xvfb. The four XFCE packages are the
# X session a new desktop starts: xfce4-session brings the session file
# xfce.desktop and startxfce4. eatmydata turns the fsync of
# every unpacked package off: the 500 packages take minutes more with it, and a
# layer that broke is built again anyway.
RUN apt-get update -qq && \
    apt-get install -y -qq --no-install-recommends eatmydata >/dev/null && \
    eatmydata apt-get install -y -qq --no-install-recommends \
        systemd systemd-sysv libpam-systemd dbus dbus-user-session \
        gnome-shell pipewire wireplumber \
        xvfb xauth xdotool xclip x11-utils x11-xserver-utils \
        xfce4-session xfwm4 xfce4-panel xfdesktop4 \
        ca-certificates curl iproute2 jq procps >/dev/null && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

# The people at the screen. The image brings a user ubuntu with uid 1000.
# mallory owns an X authority file that is not the screen user's. greeter is
# what a display manager runs its sign-in screen as. locked has a locked
# password and an account that expired in 1970, which PAM's login service
# refuses a session.
RUN userdel -r ubuntu 2>/dev/null; \
    useradd -m -u 1000 -s /bin/bash alice && \
    useradd -m -u 1001 -s /bin/bash bob && \
    useradd -m -u 1002 -s /bin/bash mallory && \
    useradd -m -u 1003 -s /bin/bash locked && usermod -L -e 1970-01-02 locked && \
    useradd -r -m -d /var/lib/greeter greeter

# What has no business in a container: nothing here may touch the devices, the
# kernel settings or the disks of the host, and a timer that starts in the
# middle of a phase would only cost time. systemd-logind is not among them, the
# suite is about its sessions.
RUN systemctl mask \
        systemd-udevd.service systemd-udevd-control.socket systemd-udevd-kernel.socket \
        systemd-udevd-varlink.socket systemd-udev-trigger.service systemd-udev-settle.service \
        systemd-modules-load.service systemd-sysctl.service systemd-pstore.service \
        dev-hugepages.mount sys-fs-fuse-connections.mount \
        fstrim.timer e2scrub_all.timer e2scrub_reap.service \
        apt-daily.timer apt-daily-upgrade.timer motd-news.timer \
        getty.target console-getty.service && \
    systemctl set-default multi-user.target && \
    mkdir -p /etc/plexd/hooks /var/lib/plexd && chmod 0700 /var/lib/plexd

COPY deploy/systemd/plexd.service deploy/systemd/plexd-session-helper.socket \
     deploy/systemd/plexd-session-helper@.service /etc/systemd/system/
COPY test/e2e/desktop/init.sh /init
COPY test/e2e/desktop/gnome-window.js /opt/gnome-window.js
COPY --from=build /out/tests /opt/tests
COPY --from=build /out/bin/plexd /out/bin/xwindow /usr/local/bin/

STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/init"]
