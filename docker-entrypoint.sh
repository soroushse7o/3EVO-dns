#!/bin/sh
set -e
if [ "$(id -u)" = "0" ]; then
  mkdir -p /data
  chown devdns:devdns /data
  exec su-exec devdns devdns "$@"
fi
exec devdns "$@"
