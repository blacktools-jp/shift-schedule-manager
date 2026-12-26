<#
.SYNOPSIS
    GitHub Actions を使わず、ローカルで全検証を実行する(Actions の利用料金は発生しない)。
#>
param([switch]$SkipBrowser)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

function Invoke-Step([string]$Name, [scriptblock]$Command) {
    Write-Host "== $Name"
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$Name に失敗しました (exit $LASTEXITCODE)。" }
}

Invoke-Step "cargo fmt" { cargo fmt --check }
Invoke-Step "cargo clippy" { cargo clippy --locked --all-targets -- -D warnings }
Invoke-Step "cargo test" { cargo test --locked }
Invoke-Step "UI contracts" { node tests/run-ui-contracts.cjs }
if (-not $SkipBrowser) {
    Invoke-Step "cargo build" { cargo build --locked }
    Invoke-Step "browser E2E" { node tests/admin_browser_ui.cjs }
}
Write-Host "すべての検証に成功しました。"
