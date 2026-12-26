$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $repoRoot

$cargoCommand = Get-Command cargo -ErrorAction SilentlyContinue
if (-not $cargoCommand) {
    throw 'Rust が見つかりません。rustup で Rust stable をインストールし、PowerShellを開き直してください。'
}

$dataDirectory = Join-Path $repoRoot 'data'
New-Item -ItemType Directory -Path $dataDirectory -Force | Out-Null
$databasePath = Join-Path $dataDirectory 'preview.sqlite3'

$port = 3000
while ($port -le 3010) {
    $listener = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    if (-not $listener) { break }
    $port++
}
if ($port -gt 3010) {
    throw '3000〜3010番ポートがすべて使用中です。使用中のアプリを終了してから再実行してください。'
}

$env:PALLOG_BIND_ADDR = "127.0.0.1:$port"
$env:PALLOG_DATABASE_PATH = $databasePath
$baseUrl = "http://127.0.0.1:$port"

Write-Host 'PalLogをビルドして起動します。初回は数分かかる場合があります。'
$server = Start-Process `
    -FilePath $cargoCommand.Source `
    -ArgumentList @('run', '--locked') `
    -WorkingDirectory $repoRoot `
    -NoNewWindow `
    -PassThru

$ready = $false
for ($attempt = 0; $attempt -lt 300; $attempt++) {
    $server.Refresh()
    if ($server.HasExited) {
        throw 'サーバーが終了しました。上に表示されたCargo/Rustのエラーを確認してください。'
    }

    try {
        $health = Invoke-RestMethod -Uri "$baseUrl/healthz" -TimeoutSec 2
        if ($health.status -eq 'ok') {
            $ready = $true
            break
        }
    } catch {
        Start-Sleep -Seconds 1
    }
}
if (-not $ready) {
    Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    throw 'サーバーの起動を確認できませんでした。Cargo/Rustのエラーを確認してください。'
}

function Send-PreviewJson {
    param(
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][hashtable]$Value
    )

    $json = $Value | ConvertTo-Json -Depth 10 -Compress
    $body = [System.Text.Encoding]::UTF8.GetBytes($json)
    Invoke-RestMethod `
        -Uri "$baseUrl$Path" `
        -Method $Method `
        -ContentType 'application/json; charset=utf-8' `
        -Body $body `
        -TimeoutSec 10
}

$stores = @(Invoke-RestMethod -Uri "$baseUrl/api/stores" -TimeoutSec 10)
if ($stores.Count -eq 0) {
    $null = Send-PreviewJson -Method Post -Path '/api/stores' -Value @{
        storeId = 'demo-central'
        name = '中央店（デモ）'
        timezone = 'Asia/Tokyo'
    }
    $null = Send-PreviewJson -Method Post -Path '/api/stores' -Value @{
        storeId = 'demo-east'
        name = '東店（デモ）'
        timezone = 'Asia/Tokyo'
    }
    $null = Send-PreviewJson -Method Post -Path '/api/staff' -Value @{
        staffId = 'DEMO-001'
        name = 'デモスタッフ'
        role = 'staff'
        joinDate = (Get-Date -Format 'yyyy-MM-dd')
    }

    $null = Invoke-RestMethod -Uri "$baseUrl/api/stores/demo-central/staff/DEMO-001" -Method Put -TimeoutSec 10
    $null = Invoke-RestMethod -Uri "$baseUrl/api/stores/demo-east/staff/DEMO-001" -Method Put -TimeoutSec 10

    $now = Get-Date
    $firstShift = Get-Date -Year $now.Year -Month $now.Month -Day 12
    $secondShift = Get-Date -Year $now.Year -Month $now.Month -Day 18
    $month = $now.ToString('yyyy-MM')
    $null = Send-PreviewJson -Method Post -Path '/api/stores/demo-central/shifts' -Value @{
        staffId = 'DEMO-001'
        date = $firstShift.ToString('yyyy-MM-dd')
        startTime = '10:00'
        endTime = '15:00'
    }
    $null = Send-PreviewJson -Method Post -Path '/api/stores/demo-east/shifts' -Value @{
        staffId = 'DEMO-001'
        date = $secondShift.ToString('yyyy-MM-dd')
        startTime = '12:00'
        endTime = '18:00'
    }
    $null = Send-PreviewJson -Method Put -Path "/api/staff/DEMO-001/shift-requests/$month" -Value @{
        entries = @(@{
            date = $firstShift.AddDays(2).ToString('yyyy-MM-dd')
            preferredStart = '09:00'
            preferredEnd = '17:00'
            note = 'デモ希望（編集して保存できます）'
        })
    }
}

Write-Host "スタッフ画面: $baseUrl/"
Write-Host "管理者画面: $baseUrl/admin"
Write-Host 'スタッフID: DEMO-001'
Write-Host "デモDB: $databasePath"
Write-Host '終了するには、このPowerShellで Ctrl+C を押してください。'
Start-Process "$baseUrl/"

Wait-Process -Id $server.Id
