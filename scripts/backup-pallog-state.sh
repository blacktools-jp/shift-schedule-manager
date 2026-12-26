#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  printf '%s\n' 'Run this script as root (for example, sudo scripts/backup-pallog-state.sh /restricted/backups).' >&2
  exit 2
fi

if [[ "$#" -ne 1 || ! -d "$1" ]]; then
  printf '%s\n' 'Usage: backup-pallog-state.sh EXISTING_RESTRICTED_BACKUP_DIRECTORY' >&2
  exit 2
fi

backup_directory=$(realpath -e -- "$1")
timestamp=$(date -u +%Y%m%dT%H%M%SZ)
published_directory="$backup_directory/pallog-backup-$timestamp"
if [[ -e "$published_directory" ]]; then
  printf '%s\n' 'A backup with this timestamp already exists.' >&2
  exit 1
fi
if ! systemctl is-active --quiet pallog.service; then
  printf '%s\n' 'pallog.service must be active before the consistent backup can start.' >&2
  exit 1
fi

staging_directory=$(mktemp -d "$backup_directory/.pallog-backup-$timestamp.XXXXXX")
chmod 0700 "$staging_directory"
chown pallog:pallog "$staging_directory"
service_stopped=0

cleanup() {
  local result=$?
  trap - EXIT
  if [[ "$service_stopped" -eq 1 ]]; then
    systemctl start pallog.service || result=1
  fi
  if [[ -n "${staging_directory:-}" && -d "$staging_directory" ]]; then
    rm -rf -- "$staging_directory"
  fi
  exit "$result"
}
trap cleanup EXIT

service_stopped=1
systemctl stop pallog.service
runuser -u pallog -- env PALLOG_DATABASE_PATH=/var/lib/pallog/pallog.sqlite3 \
  /usr/local/bin/pallog backup --output "$staging_directory/pallog.sqlite3"
runuser -u pallog -- tar --numeric-owner --create \
  --file="$staging_directory/attachments.tar" \
  --directory=/var/lib/pallog attachments
chmod 0600 "$staging_directory/pallog.sqlite3" "$staging_directory/attachments.tar"
chown root:root "$staging_directory/pallog.sqlite3" "$staging_directory/attachments.tar"
chown root:root "$staging_directory"
mv -- "$staging_directory" "$published_directory"
staging_directory=''
printf 'Verified matching database and receipt archive: %s\n' "$published_directory"
