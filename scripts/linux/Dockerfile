FROM rust:1.100.0
# The message bus and systemd-resolved are what the tests set the resolvers of an interface
# through; installing the latter leaves the file of the container's resolvers as it is.
RUN apt-get update \
    && apt-get install -y --no-install-recommends dbus iproute2 iperf3 iputils-ping procps systemd-resolved \
    && rm -rf /var/lib/apt/lists/*
