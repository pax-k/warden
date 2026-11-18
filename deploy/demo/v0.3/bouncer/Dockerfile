FROM debian:12
ARG ARCH=arm64
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL https://github.com/crowdsecurity/cs-custom-bouncer/releases/download/v0.0.22/crowdsec-custom-bouncer-linux-${ARCH}.tgz \
    | tar -xz -C /opt && ln -s /opt/crowdsec-custom-bouncer-*/crowdsec-custom-bouncer /usr/local/bin/crowdsec-custom-bouncer
