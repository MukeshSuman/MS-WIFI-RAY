FROM python:3.12-slim-bookworm

# `ip` neighbours padhne ke liye, ping sirf device page ke button ke liye.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 iputils-ping libcap2-bin \
    && rm -rf /var/lib/apt/lists/* \
    && setcap cap_net_raw+ep "$(command -v ping)" \
    && groupadd --system --gid 1000 scanner \
    && useradd --system --uid 1000 --gid scanner --home-dir /app --shell /usr/sbin/nologin scanner \
    && mkdir -p /app /data \
    && chown scanner:scanner /data

WORKDIR /app
COPY entrypoint.sh /app/
COPY wifi_scanner /app/wifi_scanner
RUN chmod 755 /app/entrypoint.sh && chmod -R a+rX /app

ENV PYTHONUNBUFFERED=1 WIFI_DATA_DIR=/data PORT=8765
EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8765')+'/api/health', timeout=3)"

ENTRYPOINT ["/app/entrypoint.sh"]
