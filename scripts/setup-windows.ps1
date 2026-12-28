<#
.SYNOPSIS
    Checks (and optionally installs via official winget sources) IronBox Windows 11 prerequisites.
.PARAMETER InstallMissing
    When supplied in an elevated Administrator PowerShell, installs missing MSVC Build Tools,
    Rustup, and official 64-bit QEMU via winget. Never modifies Windows Firewall or network adapters.
#>
param(
    [switch]$InstallMissing
)

$ErrorActionPreference = 'Continue'

Write-Host "`n=== IronBox Windows 11 Environment Check ===" -ForegroundColor Cyan

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$cs = Get-CimInstance Win32_ComputerSystem
$totalRamGb = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)

Write-Host ("Host OS     : {0} (Build {1})" -f $os.Caption, $os.BuildNumber)
Write-Host ("CPU         : {0} ({1}C/{2}T)" -f $cpu.Name, $cpu.NumberOfCores, $cpu.NumberOfLogicalProcessors)
Write-Host ("RAM         : {0} GiB" -f $totalRamGb)
Write-Host ("Hypervisor  : HypervisorPresent={0} | AdminShell={1}" -f $cs.HypervisorPresent, $isAdmin)

$missingWinget = @()

# 1. WHPX live probe
$whpDll = Join-Path $env:SystemRoot "System32\WinHvPlatform.dll"
if (Test-Path $whpDll) {
    $whpxOk = $false
    if (Get-Command python -ErrorAction SilentlyContinue) {
        $probe = python -c "import ctypes; w=ctypes.WinDLL('WinHvPlatform.dll'); c=ctypes.c_uint32(0); wr=ctypes.c_uint32(0); hr=w.WHvGetCapability(0, ctypes.byref(c), 4, ctypes.byref(wr)); print(f'{hr}:{c.value}')" 2>$null
        if ($probe -eq "0:1") { $whpxOk = $true }
    }
    if ($whpxOk) {
        Write-Host "[PASS] Windows Hypervisor Platform (WHPX): Active and verified via WHvGetCapability" -ForegroundColor Green
    } else {
        Write-Host "[WARN] WinHvPlatform.dll exists; verify WHPX is enabled (DISM /Online /Enable-Feature /FeatureName:HypervisorPlatform /All)" -ForegroundColor Yellow
    }
} else {
    Write-Host "[FAIL] WinHvPlatform.dll missing. Enable WHPX in elevated PowerShell:" -ForegroundColor Red
    Write-Host "       DISM /Online /Enable-Feature /FeatureName:HypervisorPlatform /All" -ForegroundColor Gray
}

# 2. Visual Studio 2022 C++ Build Tools
$vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$hasMsvc = $false
if (Test-Path $vsWhere) {
    $vcPath = & $vsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($vcPath) {
        $hasMsvc = $true
        Write-Host "[PASS] Visual Studio C++ Build Tools: $vcPath" -ForegroundColor Green
    }
}
if (-not $hasMsvc) {
    Write-Host "[FAIL] Visual Studio 2022 C++ Build Tools not found." -ForegroundColor Red
    Write-Host '       Install: winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"' -ForegroundColor Gray
    $missingWinget += "msvc"
}

# 3. Rust
if (Get-Command cargo -ErrorAction SilentlyContinue) {
    Write-Host ("[PASS] Rust/Cargo: {0}" -f (& rustc --version)) -ForegroundColor Green
} else {
    Write-Host "[FAIL] Rust toolchain (x86_64-pc-windows-msvc) not found." -ForegroundColor Red
    Write-Host "       Install: winget install Rustlang.Rustup" -ForegroundColor Gray
    $missingWinget += "rust"
}

# 4. Node.js
if (Get-Command node -ErrorAction SilentlyContinue) {
    Write-Host ("[PASS] Node.js: {0}" -f (& node --version)) -ForegroundColor Green
} else {
    Write-Host "[FAIL] Node.js not found. Install: winget install OpenJS.NodeJS.LTS" -ForegroundColor Red
    $missingWinget += "node"
}

# 5. QEMU + EDK2/OVMF
$qemuExe = @("C:\Program Files\qemu\qemu-system-x86_64.exe", "C:\msys64\ucrt64\bin\qemu-system-x86_64.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $qemuExe) {
    $cmd = Get-Command qemu-system-x86_64.exe -ErrorAction SilentlyContinue
    if ($cmd) { $qemuExe = $cmd.Source }
}
if ($qemuExe) {
    $qver = (& $qemuExe --version | Select-Object -First 1)
    Write-Host "[PASS] QEMU: $qver ($qemuExe)" -ForegroundColor Green
    $shareDir = Join-Path (Split-Path $qemuExe -Parent) "share"
    if (Test-Path (Join-Path $shareDir "edk2-x86_64-code.fd")) {
        Write-Host "[PASS] EDK2/OVMF UEFI Firmware found in $shareDir" -ForegroundColor Green
    } else {
        Write-Host "[WARN] EDK2 UEFI firmware not found in $shareDir" -ForegroundColor Yellow
    }
} else {
    Write-Host "[FAIL] QEMU 64-bit not found." -ForegroundColor Red
    Write-Host "       Install: winget install SoftwareFreedomConservancy.QEMU" -ForegroundColor Gray
    $missingWinget += "qemu"
}

# 6. Optional swtpm (Windows 11 vTPM 2.0) & remote-viewer (External SPICE)
$swtpmExe = @("C:\msys64\ucrt64\bin\swtpm.exe", "C:\Program Files\qemu\swtpm.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($swtpmExe) {
    Write-Host "[PASS] swtpm (Optional Windows 11 vTPM 2.0): $swtpmExe" -ForegroundColor Green
} else {
    Write-Host "[INFO] swtpm not detected (optional — only required for unmodified Windows 11 vTPM 2.0)." -ForegroundColor DarkCyan
}

$rvExe = @("C:\Program Files\VirtViewer v11.0-256\bin\remote-viewer.exe", "C:\Program Files\VirtViewer\bin\remote-viewer.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($rvExe) {
    Write-Host "[PASS] Virt-Viewer remote-viewer (Optional External SPICE): $rvExe" -ForegroundColor Green
} else {
    Write-Host "[INFO] remote-viewer not detected (optional — IronBox includes a built-in embedded RFB console)." -ForegroundColor DarkCyan
}

# 7. WebView2
$wv2 = Get-ItemProperty -Path 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}' -ErrorAction SilentlyContinue
if ($wv2.pv) {
    Write-Host "[PASS] Microsoft Edge WebView2 Runtime: $($wv2.pv)" -ForegroundColor Green
} else {
    Write-Host "[WARN] WebView2 Runtime registry key not detected in HKLM." -ForegroundColor Yellow
}

if ($InstallMissing -and $missingWinget.Count -gt 0) {
    if (-not $isAdmin) {
        Write-Host "`n[ERROR] -InstallMissing requires an elevated Administrator PowerShell." -ForegroundColor Red
        exit 1
    }
    Write-Host "`nInstalling missing prerequisites via official winget packages..." -ForegroundColor Cyan
    if ($missingWinget -contains "msvc") {
        winget install --exact --id Microsoft.VisualStudio.2022.BuildTools --accept-package-agreements --accept-source-agreements --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
    }
    if ($missingWinget -contains "rust") {
        winget install --exact --id Rustlang.Rustup --accept-package-agreements --accept-source-agreements
    }
    if ($missingWinget -contains "node") {
        winget install --exact --id OpenJS.NodeJS.LTS --accept-package-agreements --accept-source-agreements
    }
    if ($missingWinget -contains "qemu") {
        winget install --exact --id SoftwareFreedomConservancy.QEMU --accept-package-agreements --accept-source-agreements
    }
    Write-Host "Installation complete. Open a new terminal so updated PATH variables take effect." -ForegroundColor Green
}

Write-Host "`nNote: IronBox never silently modifies Windows Firewall or host network adapters.`n" -ForegroundColor DarkGray
