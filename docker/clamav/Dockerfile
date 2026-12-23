FROM alpine:3.20

RUN apk add --no-cache clamav clamav-daemon netcat-openbsd \
    && mkdir -p /var/lib/clamav /run/clamav \
    && chown -R clamav:clamav /var/lib/clamav /run/clamav /etc/clamav

RUN cat <<'EOF' > /etc/clamav/clamd.conf
LogTime yes
LogVerbose no
Foreground yes
User clamav
LocalSocket /run/clamav/clamd.sock
TCPSocket 3310
TCPAddr 0.0.0.0
StreamMaxLength 1024M
MaxFileSize 1024M
MaxScanSize 2048M
MaxFiles 50000
MaxRecursion 16
ReadTimeout 300
ConcurrentDatabaseReload no
DatabaseDirectory /var/lib/clamav
EOF

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 3310

HEALTHCHECK --interval=10s --timeout=5s --start-period=120s --retries=20 \
    CMD printf 'zPING\0' | nc -w 3 127.0.0.1 3310 | grep -q PONG

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
