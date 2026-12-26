#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this script as root." >&2
  exit 1
fi

if ! getent group pallog >/dev/null; then
  /usr/sbin/groupadd --system pallog
fi
if ! getent passwd pallog >/dev/null; then
  /usr/sbin/useradd --system --gid pallog --home-dir /var/lib/pallog --create-home --shell /usr/sbin/nologin pallog
fi

/usr/bin/install -d -o pallog -g pallog -m 0700 /var/lib/pallog
/usr/bin/install -d -o pallog -g pallog -m 0700 /var/lib/pallog/attachments
