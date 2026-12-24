# One image for every container of the delivery fixture: the nodes and the relay.
# It copies nothing from the repository; scripts and the binary are mounted.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    xvfb xauth xclip libwayland-client0 libgcc-s1 python3 openssl gnome-keyring libglib2.0-bin dbus-x11 dbus-daemon \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home tester
USER tester
WORKDIR /tmp
