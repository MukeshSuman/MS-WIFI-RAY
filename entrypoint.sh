#!/bin/sh
# Root se data folder likhne layak banao, phir scanner user par chalo.
set -e
mkdir -p /data
chown -R scanner:scanner /data
exec setpriv --reuid=scanner --regid=scanner --init-groups -- python -u -m wifi_scanner
