# The lab runner resolves the official Ubuntu tag to an immutable digest
# before building. This is a per-run provenance record, not a release pin.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends wireguard-tools iproute2 iputils-ping \
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["/usr/bin/sleep", "infinity"]
