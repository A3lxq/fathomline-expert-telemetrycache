FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        redis-server \
        openssh-server \
        sudo \
        gawk \
        procps \
        python3 \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /var/lib/redis-telemetry /var/log/telemetrycache /run/telemetrycache

COPY docker/redis-telemetry.conf /etc/redis-telemetry.conf
COPY docker/sshd-telemetrycache.conf /etc/ssh/sshd_config.d/90-telemetrycache.conf
COPY docker/telemetry_watch.py /opt/telemetry_watch.py
COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh /opt/telemetry_watch.py

EXPOSE 6379 22

ENTRYPOINT ["/opt/entrypoint.sh"]
