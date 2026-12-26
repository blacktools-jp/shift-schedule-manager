#!/bin/sh
set -eu
umask 077

environment_file="/etc/pallog/pallog.env"
redirect_uri="https://pallog.example.com/api/auth/google/callback"
client_id=""
secret_file=""
dry_run=0
environment_tmp=""
backup_tmp=""
old_stty=""

cleanup() {
  if [ -n "${old_stty:-}" ]; then
    stty "$old_stty" </dev/tty 2>/dev/null || true
    old_stty=""
  fi
  if [ -n "${environment_tmp:-}" ]; then
    /bin/rm -f "$environment_tmp"
  fi
  if [ -n "${backup_tmp:-}" ]; then
    /bin/rm -f "$backup_tmp"
  fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

usage() {
  cat <<'EOF'
Usage: provision-google-oidc.sh --client-id <CLIENT_ID> [options]

Options:
  --client-id <ID>       Google OAuth 2.0 Client ID (required)
  --redirect-uri <URI>   HTTPS callback URI ending in /api/auth/google/callback
                         (default: https://pallog.example.com/api/auth/google/callback)
  --secret-file <PATH>   Read Google OAuth Client Secret from a root-protected file
                         (if omitted, reads interactively from TTY without echo)
  --env-file <PATH>      Target systemd EnvironmentFile (default: /etc/pallog/pallog.env)
  --dry-run              Validate inputs and paths without modifying files
  --help                 Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --client-id)
      [ $# -ge 2 ] || { echo "Missing value for --client-id" >&2; exit 1; }
      client_id="$2"
      shift 2
      ;;
    --redirect-uri)
      [ $# -ge 2 ] || { echo "Missing value for --redirect-uri" >&2; exit 1; }
      redirect_uri="$2"
      shift 2
      ;;
    --secret-file)
      [ $# -ge 2 ] || { echo "Missing value for --secret-file" >&2; exit 1; }
      secret_file="$2"
      shift 2
      ;;
    --env-file)
      [ $# -ge 2 ] || { echo "Missing value for --env-file" >&2; exit 1; }
      environment_file="$2"
      shift 2
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    --help)
      usage
      exit 0
      ;;
    *)
      echo "Unsupported argument: $1 (pass secrets via --secret-file or TTY prompt)" >&2
      exit 1
      ;;
  esac
done

validate_single_line_token() {
  label="$1"
  value="$2"
  [ -n "$value" ] || { echo "$label must not be empty." >&2; exit 1; }
  [ "${#value}" -le 512 ] || { echo "$label exceeds maximum length." >&2; exit 1; }
  case "$value" in
    *[[:space:]]*|*[[:cntrl:]]*|*\"*|*\'*|*\\*|*\$*|*\#*|*\;*)
      echo "$label must not contain whitespace, control characters, quotes, or systemd env metacharacters." >&2
      exit 1
      ;;
  esac
}

validate_single_line_token "Client ID" "$client_id"
validate_single_line_token "Redirect URI" "$redirect_uri"

case "$redirect_uri" in
  https://*/api/auth/google/callback)
    ;;
  *)
    echo "Redirect URI must be an https:// URL ending with /api/auth/google/callback." >&2
    exit 1
    ;;
esac
case "$redirect_uri" in
  *\?*|*\#*|*@*)
    echo "Redirect URI must not contain userinfo, query string, or fragment." >&2
    exit 1
    ;;
esac

if [ -n "$secret_file" ]; then
  if [ -L "$secret_file" ] || [ ! -f "$secret_file" ]; then
    echo "Secret file must be an existing regular non-symlink file." >&2
    exit 1
  fi
  IFS= read -r client_secret <"$secret_file" || true
  client_secret=$(printf '%s' "$client_secret" | tr -d '\r')
else
  has_tty=0
  if { : </dev/tty; } 2>/dev/null; then
    has_tty=1
  fi
  if [ "$dry_run" -eq 1 ] && [ "$has_tty" -eq 0 ]; then
    echo "Dry-run without --secret-file or TTY: skipping secret prompt." >&2
    client_secret="dry-run-placeholder"
  else
    [ "$has_tty" -eq 1 ] || { echo "TTY unavailable; provide --secret-file." >&2; exit 1; }
    printf 'Enter Google Client Secret (input hidden): ' >/dev/tty
    old_stty=$(stty -g </dev/tty)
    stty -echo </dev/tty
    IFS= read -r client_secret </dev/tty || true
    stty "$old_stty" </dev/tty
    old_stty=""
    printf '\n' >/dev/tty
    client_secret=$(printf '%s' "$client_secret" | tr -d '\r')
  fi
fi

validate_single_line_token "Client Secret" "$client_secret"

config_dir=$(dirname "$environment_file")
if [ -L "$config_dir" ] || [ -L "$environment_file" ]; then
  echo "Refusing symlinked PalLog configuration paths." >&2
  exit 1
fi

if [ "$dry_run" -eq 1 ]; then
  echo "[dry-run] Validated Google OIDC settings."
  echo "  Target env file: $environment_file"
  echo "  Auth methods: PALLOG_AUTH_METHODS=passcode,google"
  echo "  Redirect URI: $redirect_uri"
  echo "  No files were modified."
  unset client_secret
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this script as root to update $environment_file." >&2
  exit 1
fi

install -d -o root -g root -m 0750 "$config_dir"

if [ -e "$environment_file" ]; then
  if [ ! -f "$environment_file" ]; then
    echo "Target env path exists and is not a regular file." >&2
    exit 1
  fi
  backup_file="${environment_file}.bak"
  if [ -L "$backup_file" ]; then
    echo "Refusing symlinked backup file: $backup_file" >&2
    exit 1
  fi
  backup_tmp=$(mktemp "${config_dir}/.pallog.env.bak.XXXXXXXX")
  chmod 0600 "$backup_tmp"
  chown root:root "$backup_tmp"
  cp "$environment_file" "$backup_tmp"
  mv -f "$backup_tmp" "$backup_file"
  backup_tmp=""
  chown root:root "$backup_file"
  chmod 0600 "$backup_file"
fi

environment_tmp=$(mktemp "${config_dir}/.pallog.env.XXXXXXXX")
chmod 0600 "$environment_tmp"
chown root:root "$environment_tmp"

if [ -e "$environment_file" ]; then
  grep -v -E '^(PALLOG_AUTH_METHODS|PALLOG_GOOGLE_CLIENT_ID|PALLOG_GOOGLE_CLIENT_SECRET|PALLOG_GOOGLE_REDIRECT_URI)=' "$environment_file" >"$environment_tmp" || true
fi

{
  printf 'PALLOG_AUTH_METHODS=passcode,google\n'
  printf 'PALLOG_GOOGLE_CLIENT_ID=%s\n' "$client_id"
  printf 'PALLOG_GOOGLE_CLIENT_SECRET=%s\n' "$client_secret"
  printf 'PALLOG_GOOGLE_REDIRECT_URI=%s\n' "$redirect_uri"
} >>"$environment_tmp"

unset client_secret

mv -f "$environment_tmp" "$environment_file"
environment_tmp=""
chown root:root "$environment_file"
chmod 0600 "$environment_file"

echo "Updated $environment_file (root:root 0600)."
echo "Next steps:"
echo "  1. sudo systemctl restart pallog.service"
echo "  2. Verify: curl --fail https://pallog.example.com/api/auth/options"
if [ -e "${environment_file}.bak" ]; then
  echo "Rollback if needed:"
  echo "  sudo cp -a ${environment_file}.bak $environment_file && sudo systemctl restart pallog.service"
fi
