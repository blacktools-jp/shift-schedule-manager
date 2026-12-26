$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $repoRoot

$envFile = Join-Path $repoRoot '.env'
if (Test-Path $envFile) {
    Get-Content $envFile -Encoding UTF8 | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith('#') -and $line -match '^([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {
            $name = $Matches[1]
            $val = $Matches[2].Trim()
            if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
                $val = $val.Substring(1, $val.Length - 2)
            }
            if (-not [Environment]::GetEnvironmentVariable($name, 'Process')) {
                [Environment]::SetEnvironmentVariable($name, $val, 'Process')
            }
        }
    }
}

if (-not $env:PALLOG_BIND_ADDR) {
    $env:PALLOG_BIND_ADDR = '127.0.0.1:3000'
}
$env:PALLOG_AUTH_METHODS = 'passcode,google'
if (-not $env:PALLOG_GOOGLE_REDIRECT_URI) {
    $env:PALLOG_GOOGLE_REDIRECT_URI = 'http://localhost:3000/api/auth/google/callback'
}

if (-not $env:PALLOG_GOOGLE_CLIENT_ID) {
    $clientId = (Read-Host 'Google Client ID').Trim()
    if (-not $clientId) {
        throw 'Google Client ID が空です。'
    }
    $env:PALLOG_GOOGLE_CLIENT_ID = $clientId
}

if (-not $env:PALLOG_GOOGLE_CLIENT_SECRET) {
    $secureSecret = Read-Host 'Google Client Secret' -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureSecret)
    try {
        $plainSecret = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        if (-not $plainSecret) {
            throw 'Google Client Secret が空です。'
        }
        $env:PALLOG_GOOGLE_CLIENT_SECRET = $plainSecret
        $plainSecret = $null
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

if (-not $env:PALLOG_QR_MASTER_KEY) {
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $env:PALLOG_QR_MASTER_KEY = [Convert]::ToBase64String($bytes)
    Write-Host '開発用の一時 PALLOG_QR_MASTER_KEY を生成しました。'
}

Write-Host ''
Write-Host 'Google OIDC 有効状態で PalLog を起動します:'
Write-Host "  ログイン画面: http://localhost:3000/login"
Write-Host "  Callback URI: $env:PALLOG_GOOGLE_REDIRECT_URI"
Write-Host '  注意: Cookie 送信のため 127.0.0.1 ではなく http://localhost:3000 で開いてください。'
Write-Host ''

& cargo run --locked
