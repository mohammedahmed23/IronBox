<#
.SYNOPSIS
    Runs full formatting, linting, unit/integration tests, frontend build, and Tauri 2 Windows installer bundling.
#>
param(
    [switch]$SkipBundle
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot

Write-Host "=== 1/5 Rust Formatting Check ===" -ForegroundColor Cyan
Push-Location $RepoRoot
try {
    cargo fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { throw "cargo fmt check failed" }

    Write-Host "=== 2/5 Rust Clippy (-D warnings) ===" -ForegroundColor Cyan
    cargo clippy --workspace --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }

    Write-Host "=== 3/5 Rust Unit & Integration Tests ===" -ForegroundColor Cyan
    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }

    Write-Host "=== 4/5 Frontend Typecheck, Tests & Production Build ===" -ForegroundColor Cyan
    Push-Location (Join-Path $RepoRoot "apps\desktop")
    try {
        npm.cmd ci
        if ($LASTEXITCODE -ne 0) { npm.cmd install }
        npm.cmd run test
        if ($LASTEXITCODE -ne 0) { throw "Vitest failed" }
        npm.cmd run build
        if ($LASTEXITCODE -ne 0) { throw "Frontend build failed" }

        if (-not $SkipBundle) {
            Write-Host "=== 5/5 Tauri 2 Windows NSIS & MSI Packaging ===" -ForegroundColor Cyan
            npm.cmd run tauri build
            if ($LASTEXITCODE -ne 0) { throw "Tauri bundle failed" }
        }
    } finally {
        Pop-Location
    }
} finally {
    Pop-Location
}

Write-Host "`nBuild completed successfully." -ForegroundColor Green
