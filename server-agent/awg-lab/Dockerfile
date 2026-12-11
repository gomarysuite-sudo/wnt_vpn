ARG BASE_IMAGE
FROM ${BASE_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iputils-ping && rm -rf /var/lib/apt/lists/*
COPY --chmod=0555 amneziawg-go /usr/local/bin/amneziawg-go
COPY --chmod=0555 awg /usr/local/bin/awg
ENV LOG_LEVEL=silent
ENTRYPOINT ["/usr/local/bin/amneziawg-go","-f","labawg0"]
