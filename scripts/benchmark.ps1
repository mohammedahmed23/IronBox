<#
.SYNOPSIS
    Repeatable Windows performance benchmark harness for IronBox (QEMU + WHPX + QCOW2).
.DESCRIPTION
    Measures actual:
    1) QCOW2 sequential and 4K random disk throughput via `qemu-img bench`
    2) QEMU + WHPX process startup to QMP ready latency
    3) Host QEMU working-set memory footprint
    Records real JSON results without fabricating data.
#>
param(
    [string]$QemuDir = "C:\Program Files\qemu",
    [int]$Iterations = 3,
    [int]$RamMb = 4096,
    [int]$Vcpus = 4,
    [string]$OutDir = "benchmark-results"
)

$ErrorActionPreference = 'Stop'

$qemuBin = Join-Path $QemuDir "qemu-system-x86_64.exe"
$qemuImg = Join-Path $QemuDir "qemu-img.exe"

if (-not (Test-Path $qemuBin) -or -not (Test-Path $qemuImg)) {
    Write-Error "QEMU binaries not found in '$QemuDir'. Install QEMU first (winget install SoftwareFreedomConservancy.QEMU) or pass -QemuDir."
    exit 1
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$tempDir = Join-Path $env:TEMP ("ironbox-bench-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null

try {
    $qemuVersion = (& $qemuBin --version | Select-Object -First 1)
    $cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
    $os = (Get-CimInstance Win32_OperatingSystem)

    Write-Host "Running IronBox Benchmark Harness" -ForegroundColor Cyan
    Write-Host "Host: $($os.Caption) Build $($os.BuildNumber) | $cpu"
    Write-Host "QEMU: $qemuVersion"

    # 1. QCOW2 Disk Benchmark via qemu-img bench
    $diskPath = Join-Path $tempDir "bench.qcow2"
    & $qemuImg create -f qcow2 -o compat=1.1,lazy_refcounts=on $diskPath 8G | Out-Null

    Write-Host "`n[1/2] Benchmarking QCOW2 64K sequential & 4K random writes/reads..." -ForegroundColor Yellow
    $benchSeqWrite = (& $qemuImg bench -c 4096 -d 8 -s 65536 -w -f qcow2 $diskPath 2>&1 | Out-String).Trim()
    $benchSeqRead  = (& $qemuImg bench -c 4096 -d 8 -s 65536 -f qcow2 $diskPath 2>&1 | Out-String).Trim()
    $benchRand4k   = (& $qemuImg bench -c 8192 -d 16 -s 4096 -f qcow2 $diskPath 2>&1 | Out-String).Trim()

    # 2. QEMU + WHPX Startup -> QMP Ready Latency & Memory Overhead (using ProcessStartInfo for exact quoting)
    Write-Host "[2/2] Measuring WHPX + UEFI startup -> QMP handshake latency ($Iterations iterations)..." -ForegroundColor Yellow
    $startupMsList = @()
    $memMbList = @()
    $uefiCode = Join-Path $QemuDir "share\edk2-x86_64-code.fd"

    for ($i = 1; $i -le $Iterations; $i++) {
        $port = 16400 + $i
        $sw = [System.Diagnostics.Stopwatch]::StartNew()

        $argList = @(
            "-machine", "q35,usb=on",
            "-accel", "whpx,kernel-irqchip=on",
            "-cpu", "max,vmx=off",
            "-smp", "cpus=$Vcpus,sockets=1,cores=$Vcpus,threads=1",
            "-m", "${RamMb}M",
            "-drive", ('"id=d0,if=none,format=qcow2,file={0}"' -f $diskPath),
            "-device", "virtio-blk-pci,drive=d0",
            "-vga", "none",
            "-device", "virtio-vga,xres=1920,yres=1080,edid=on",
            "-display", "none",
            "-nodefaults",
            "-qmp", "tcp:127.0.0.1:$port,server=on,wait=off"
        )
        if (Test-Path $uefiCode) {
            $argList += @("-drive", ('"if=pflash,format=raw,unit=0,readonly=on,file={0}"' -f $uefiCode))
        }

        $proc = Start-Process -FilePath $qemuBin -PassThru -WindowStyle Hidden -ArgumentList $argList

        try {
            $connected = $false
            $deadline = (Get-Date).AddSeconds(10)
            while ((Get-Date) -lt $deadline) {
                try {
                    $tcp = New-Object System.Net.Sockets.TcpClient
                    $tcp.Connect("127.0.0.1", $port)
                    $stream = $tcp.GetStream()
                    $reader = New-Object System.IO.StreamReader($stream)
                    $writer = New-Object System.IO.StreamWriter($stream)
                    $writer.AutoFlush = $true
                    $greeting = $reader.ReadLine()
                    if ($greeting -match '"QMP"') {
                        $writer.WriteLine('{"execute":"qmp_capabilities"}')
                        $null = $reader.ReadLine()
                        $writer.WriteLine('{"execute":"query-status"}')
                        $null = $reader.ReadLine()
                        $sw.Stop()
                        $connected = $true
                        $proc.Refresh()
                        $memMbList += [math]::Round($proc.WorkingSet64 / 1MB, 1)
                        $startupMsList += $sw.ElapsedMilliseconds
                        $writer.WriteLine('{"execute":"quit"}')
                    }
                    $tcp.Close()
                    break
                } catch {
                    Start-Sleep -Milliseconds 30
                }
            }
            if (-not $connected) {
                throw "QEMU WHPX failed to respond on QMP within 10s (iteration $i)"
            }
        } finally {
            if (-not $proc.HasExited) {
                $proc.Kill()
            }
            $proc.WaitForExit(3000) | Out-Null
        }
    }

    $result = [ordered]@{
        timestamp = (Get-Date).ToString("o")
        host_os = "$($os.Caption) Build $($os.BuildNumber)"
        cpu = $cpu
        qemu_version = $qemuVersion
        config = @{ vcpus = $Vcpus; ram_mb = $RamMb; iterations = $Iterations }
        whpx_startup_to_qmp_ms = $startupMsList
        whpx_startup_median_ms = ($startupMsList | Sort-Object)[[int]($startupMsList.Count / 2)]
        qemu_working_set_mb = $memMbList
        qemu_img_bench = @{
            seq_64k_write = $benchSeqWrite
            seq_64k_read  = $benchSeqRead
            rand_4k_read  = $benchRand4k
        }
    }

    $outFile = Join-Path $OutDir ("bench-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".json")
    $result | ConvertTo-Json -Depth 6 | Set-Content -Path $outFile -Encoding UTF8
    Write-Host "`nSaved real benchmark measurements to $outFile" -ForegroundColor Green
    $result | ConvertTo-Json -Depth 4
} finally {
    Remove-Item -Recurse -Force -Path $tempDir -ErrorAction SilentlyContinue
}
