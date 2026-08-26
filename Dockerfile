# TraffMonetizer CLI container — NO PROXY edition
# Deploys on Back4app Containers (free tier).
#
# The upstream image `traffmonetizer/cli_v2` ships a static musl binary at
# /usr/local/bin/cli. Run args:  start accept --token <TOKEN>
#
# Back4app is a Web PaaS and REQUIRES the container to expose a TCP port
# (it routes HTTPS traffic to it). TraffMonetizer is a network client with
# no listener, so we also run a tiny HTTP server in the background as a
# health/probe placeholder. The real workload is `cli start accept ...`.
#
# This edition has NO proxy machinery: no gost, no /etc/hosts override, no
# TM_PROXY. The cli connects directly through Back4app's own egress. We have
# verified that TraffMonetizer accepts this client's datacenter egress (a
# machine came online at an AWS IP and earned), so the proxy layer is simply
# unnecessary here.
#
# Multi-account note: every Back4app free container shares the same AWS
# egress pool, so N forks will all show the SAME IP to TraffMonetizer and
# will NOT be counted as N separate machines. For truly independent IPs you
# need a different egress per container (different PaaS platform, or your own
# VPS with a per-container residential SOCKS5 proxy) — not something this
# image can do on its own.

FROM traffmonetizer/cli_v2:latest AS builder

FROM alpine:3.20
RUN apk add --no-cache python3 ca-certificates

COPY --from=builder /usr/local/bin/cli /usr/local/bin/cli
# Tiny HTTP server that doubles as the health probe (/) and a remote-readable
# diagnostic endpoint (/diag, /tcp-test, /socks-test, /cli-target).
COPY diag_server.py /diag_server.py
# Boot script: launches diag_server, then exec's cli as PID 1.
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Token supplied at runtime via the Back4app dashboard env var TM_TOKEN.
# (kept out of the repo on purpose)
ENV TM_TOKEN=
ENV HEALTH_PORT=8080

EXPOSE 80 8080

CMD ["/entrypoint.sh"]
