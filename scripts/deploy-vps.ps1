<#
.SYNOPSIS
    ローカルPCから Linux バイナリを直接 VPS (your-vps.example.com) へ手動デプロイするスクリプト。
    GitHub Actions は使用しない。
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$BinaryPath,
    [string]$HostName = "your-vps.example.com",
    [string]$User = "ubuntu",
    [string]$KeyPath = "KEY/DBSERVER.key",
    [switch]$UpdateCaddy,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $KeyPath)) {
    throw "SSH鍵が見つかりません: $KeyPath"
}
if (-not (Test-Path $BinaryPath)) {
    throw "バイナリが見つかりません: $BinaryPath"
}

$actualHash = (Get-FileHash -Path $BinaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "1. ローカルバイナリ SHA-256: $actualHash"

if ($DryRun) {
    Write-Host "[DryRun] ここで終了します。実サーバーへの転送・再起動は行いません。"
    return
}

$ts = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$remoteTmp = "/tmp/pallog.new.$ts"
Write-Host "2. バイナリを VPS へ転送中..."
scp -i $KeyPath -o StrictHostKeyChecking=accept-new $BinaryPath "${User}@${HostName}:${remoteTmp}"
if ($LASTEXITCODE -ne 0) { throw "scp に失敗しました。" }

if ($UpdateCaddy) {
    $caddyfile = Join-Path (Split-Path -Parent $PSScriptRoot) "deploy/caddy/Caddyfile"
    scp -i $KeyPath -o StrictHostKeyChecking=accept-new $caddyfile "${User}@${HostName}:/tmp/Caddyfile.new.$ts"
    if ($LASTEXITCODE -ne 0) { throw "Caddyfile の scp に失敗しました。" }
}

$remoteCmd = @"
set -euo pipefail
echo '$actualHash  $remoteTmp' | sha256sum -c -
sudo install -d -o pallog -g pallog -m 0700 /var/lib/pallog/backups
sudo -u pallog env PALLOG_DATABASE_PATH=/var/lib/pallog/pallog.sqlite3 /usr/local/bin/pallog backup --output /var/lib/pallog/backups/pre-deploy-$ts.sqlite3
sudo mkdir -p /var/backups/pallog/deploy-$ts
sudo chmod 700 /var/backups/pallog/deploy-$ts
sudo cp -a /usr/local/bin/pallog /var/backups/pallog/deploy-$ts/pallog.before
sudo chmod 600 /var/backups/pallog/deploy-$ts/pallog.before
sudo install -o root -g root -m 0755 $remoteTmp /usr/local/bin/pallog
rm -f $remoteTmp
sudo systemctl restart pallog.service
sudo systemctl is-active pallog.service
curl -fsS http://127.0.0.1:3000/healthz
curl -fsS http://127.0.0.1:3000/readyz
sudo find /var/lib/pallog/backups -maxdepth 1 -type f -name 'pre-deploy-*.sqlite3' -printf '%f\n' | sort -r | tail -n +15 | xargs -r -I{} sudo rm -- /var/lib/pallog/backups/{}
"@

if ($UpdateCaddy) {
    # サーバーの Caddyfile に他サイトの設定がある場合は、上書きせず中止する。
    $remoteCmd += @"

if sudo grep -E '^[^[:space:]#}].*\{' /etc/caddy/Caddyfile | grep -qv '^pallog\.example\.com'; then
  echo 'server Caddyfile has other site blocks; merge it manually' >&2
  exit 1
fi
sudo caddy validate --config /tmp/Caddyfile.new.$ts --adapter caddyfile
sudo cp -a /etc/caddy/Caddyfile /var/backups/pallog/deploy-$ts/Caddyfile.before
sudo install -o root -g root -m 0644 /tmp/Caddyfile.new.$ts /etc/caddy/Caddyfile
rm -f /tmp/Caddyfile.new.$ts
sudo systemctl reload caddy
"@
}
$remoteCmd = $remoteCmd -replace "`r", ""

Write-Host "3. DBスナップショット・バイナリ退避・置換・再起動・ヘルスチェックを実行中..."
ssh -i $KeyPath -o BatchMode=yes "${User}@${HostName}" $remoteCmd
if ($LASTEXITCODE -ne 0) { throw "リモートデプロイコマンドが失敗しました。" }

Write-Host "4. 公開 HTTPS ヘルスチェック..."
curl.exe -fsS https://pallog.example.com/readyz | Out-Null
Write-Host "デプロイ完了: $actualHash"
