# Disposable package-behavior fixture only; never a production UPS service.
ARG BASE=homelab-bootstrap-test:1
FROM ${BASE}
USER root
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
 && chmod 0755 /usr/sbin/policy-rc.d \
 && apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends -y nut-client=2.8.1-5+deb13u1 \
 && rm -rf /var/lib/apt/lists/*
