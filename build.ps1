if (-NOT ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning "Administrator privileges are recommended."
    Start-Sleep -Seconds 2
}

function Test-CommandExists {
    param([string]$Command)
    return [bool](Get-Command $Command -ErrorAction SilentlyContinue)
}

Write-Host "=== SilverPE Build Environment Check ===" -ForegroundColor Cyan

$rustInstalled = (Test-CommandExists "rustc") -and (Test-CommandExists "cargo")
if (-not $rustInstalled) {
    Write-Host "[!] Rust not found. Installing Rustup..." -ForegroundColor Yellow
    winget install --exact --id Rustlang.Rustup --accept-package-agreements --accept-source-agreements
    $env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
} else {
    Write-Host "[+] Rust is already installed." -ForegroundColor Green
}

$msvcInstalled = (Test-CommandExists "link.exe") -or (Test-CommandExists "cl.exe")
if (-not $msvcInstalled) {
    Write-Host "[!] MSVC Build Tools not found. Installing Visual Studio 2022 Build Tools..." -ForegroundColor Yellow
    winget install --exact --id Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended" --accept-package-agreements --accept-source-agreements
} else {
    Write-Host "[+] MSVC Build Tools are already installed." -ForegroundColor Green
}

$rustupCheck = rustup show active-toolchain 2>$null
if ($rustupCheck -notmatch "stable-msvc") {
    Write-Host "[!] Setting Rust toolchain to stable-msvc..." -ForegroundColor Yellow
    rustup default stable-msvc
    rustup target add x86_64-pc-windows-msvc
} else {
    Write-Host "[+] Rust toolchain is already stable-msvc." -ForegroundColor Green
}

Write-Host "=== Building SilverPE (Release) ===" -ForegroundColor Cyan
$projectRoot = Get-Location
if (-not (Test-Path "$projectRoot\Cargo.toml")) {
    Write-Error "Cargo.toml not found. Run this script from the SilverPE project root."
    exit 1
}

cargo build --release

if ($LASTEXITCODE -eq 0) {
    Write-Host "=== Build Succeeded ===" -ForegroundColor Green
    $exePath = "$projectRoot\target\release\SilverPE.exe"
    if (Test-Path $exePath) {
        $mntPath = "$projectRoot\mnt"
        if (-not (Test-Path $mntPath)) {
            New-Item -ItemType Directory -Path $mntPath | Out-Null
            Write-Host "[+] Created mnt folder." -ForegroundColor Green
        }
        Copy-Item -Path $exePath -Destination "$mntPath\SilverPE.exe" -Force
        Write-Host "[+] Copied SilverPE.exe to mnt folder." -ForegroundColor Green
        Write-Host "Output: $mntPath\SilverPE.exe" -ForegroundColor Green
    }
} else {
    Write-Host "=== Build Failed ===" -ForegroundColor Red
}
