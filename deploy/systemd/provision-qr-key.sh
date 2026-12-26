#!/bin/sh
set -eu
umask 077

cleanup() {
  if [ -n "${environment_tmp:-}" ]; then
    /usr/bin/rm -f "$environment_tmp"
  fi
  if [ -n "${dropin_tmp:-}" ]; then
    /usr/bin/rm -f "$dropin_tmp"
  fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ "$(/usr/bin/id -u)" -ne 0 ]; then
  echo "Run this script as root." >&2
  exit 1
fi

service_unit=/etc/systemd/system/pallog.service
config_dir=/etc/pallog
environment_file=$config_dir/pallog.env
dropin_dir=$service_unit.d
dropin_file=$dropin_dir/20-qr-key.conf

if [ ! -f "$service_unit" ]; then
  echo "Install pallog.service before provisioning its QR key." >&2
  exit 1
fi
if [ -L "$config_dir" ] || [ -L "$environment_file" ]; then
  echo "Refusing symlinked PalLog secret paths." >&2
  exit 1
fi

/usr/bin/install -d -o root -g root -m 0750 "$config_dir"

if [ -e "$environment_file" ]; then
  /usr/bin/chown root:root "$environment_file"
  /usr/bin/chmod 0600 "$environment_file"
  proxy_entry_count=$(/usr/bin/grep -c '^PALLOG_TRUSTED_PROXY_CIDRS=' "$environment_file" || true)
  case "$proxy_entry_count" in
    0)
      /usr/bin/printf 'PALLOG_TRUSTED_PROXY_CIDRS=127.0.0.1/32\n' >>"$environment_file"
      ;;
    1)
      if ! /usr/bin/grep -Fxq 'PALLOG_TRUSTED_PROXY_CIDRS=127.0.0.1/32' "$environment_file"; then
        echo "Existing trusted proxy configuration is not the local Caddy hop." >&2
        exit 1
      fi
      ;;
    *)
      echo "Existing trusted proxy configuration is duplicated." >&2
      exit 1
      ;;
  esac
else
  environment_tmp=$(/usr/bin/mktemp "$config_dir/.pallog.env.XXXXXXXX")
  /usr/bin/chmod 0600 "$environment_tmp"
  qr_key=$(/usr/bin/openssl rand -base64 32)
  case "$qr_key" in
    ''|*[!A-Za-z0-9+/=]*)
      echo "OpenSSL returned an invalid Base64 key." >&2
      exit 1
      ;;
  esac
  /usr/bin/printf 'PALLOG_QR_MASTER_KEY=%s\nPALLOG_TRUSTED_PROXY_CIDRS=127.0.0.1/32\n' "$qr_key" >"$environment_tmp"
  unset qr_key
  /usr/bin/chown root:root "$environment_tmp"
  if ! /usr/bin/ln "$environment_tmp" "$environment_file"; then
    echo "Could not publish the QR key environment file." >&2
    exit 1
  fi
  /usr/bin/rm -f "$environment_tmp"
  environment_tmp=
fi

if [ -L "$dropin_dir" ] || [ -L "$dropin_file" ]; then
  echo "Refusing symlinked systemd drop-in paths." >&2
  exit 1
fi
/usr/bin/install -d -o root -g root -m 0755 "$dropin_dir"
dropin_tmp=$(/usr/bin/mktemp "$dropin_dir/.20-qr-key.conf.XXXXXXXX")
cat >"$dropin_tmp" <<'EOF'
[Service]
EnvironmentFile=/etc/pallog/pallog.env
EOF
/usr/bin/chown root:root "$dropin_tmp"
/usr/bin/chmod 0644 "$dropin_tmp"
if [ -e "$dropin_file" ]; then
  if ! /usr/bin/cmp -s "$dropin_tmp" "$dropin_file"; then
    echo "Existing QR key drop-in differs; refusing to overwrite it." >&2
    exit 1
  fi
  /usr/bin/chown root:root "$dropin_file"
  /usr/bin/chmod 0644 "$dropin_file"
  /usr/bin/rm -f "$dropin_tmp"
  dropin_tmp=
elif /usr/bin/ln "$dropin_tmp" "$dropin_file"; then
  /usr/bin/rm -f "$dropin_tmp"
  dropin_tmp=
else
  echo "Could not publish the QR key systemd drop-in." >&2
  exit 1
fi

/usr/bin/systemctl daemon-reload
echo "PalLog QR key environment is provisioned. Restart pallog.service to load it."
