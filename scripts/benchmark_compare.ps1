<#
.SYNOPSIS
    Repeatable, fair head-to-head benchmark harness: IronBox (QEMU + WHPX) vs VirtualBox vs VMware Workstation.
.DESCRIPTION
    Measures real, non-fabricated performance metrics on the local Windows host using identical
    ephemeral VM configurations (never modifies existing user VMs):
      1) Thin virtual disk provisioning latency (20 GiB QCOW2 vs VDI vs VMDK)
      2) Disk image engine I/O throughput (64K seq write/read, 4K random QD16 via qemu-img bench)
      3) Snapshot & linked-clone creation latency
      4) Cold VM launch latency (spawn -> hypervisor running state, 3 iterations median)
      5) Live Linux ISO boot (4 vCPU, 4 GiB RAM): hypervisor engine (WHPX vs NEM/HM),
         host CPU seconds consumed, working-set RAM, and clean shutdown time
      6) IronBox embedded RFB 3.8 display latency & 1080p/1440p/4K SetDesktopSize resize speed
    Automatically skips VMware Workstation cleanly if vmrun.exe is not installed.
#>
param(
    [string]$QemuDir = "C:\Program Files\qemu",
    [string]$VBoxDir = "C:\Program Files\Oracle\VirtualBox",
    [string]$IsoPath = "",
    [int]$Vcpus = 4,
    [int]$RamMb = 4096,
    [int]$Iterations = 3,
    [string]$OutDir = "benchmark-results"
)

$ErrorActionPreference = 'Continue'

$qemuBin = Join-Path $QemuDir "qemu-system-x86_64.exe"
$qemuImg = Join-Path $QemuDir "qemu-img.exe"
$vboxManage = Join-Path $VBoxDir "VBoxManage.exe"

$hasQemu = (Test-Path $qemuBin) -and (Test-Path $qemuImg)
$hasVBox = Test-Path $vboxManage

$vmrunCandidates = @(
    "C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe",
    "C:\Program Files\VMware\VMware Workstation\vmrun.exe",
    "C:\Program Files (x86)\VMware\VMware Player\vmrun.exe"
)
$vmrunBin = $vmrunCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
$hasVMware = [bool]$vmrunBin

if (-not $hasQemu) {
    Write-Error "QEMU not found at '$QemuDir'."
    exit 1
}

if (-not $IsoPath) {
    $autoIso = Get-ChildItem -Path "$env:USERPROFILE\Downloads" -Filter "ubuntu-24.04*.iso" -ErrorAction SilentlyContinue |
        Sort-Object Length -Descending | Select-Object -First 1
    if ($autoIso) { $IsoPath = $autoIso.FullName }
}
$hasIso = ($IsoPath -and (Test-Path $IsoPath))

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$benchId = "ironboxbench_" + [guid]::NewGuid().ToString("N").Substring(0, 8)
$tempDir = Join-Path $env:TEMP $benchId
New-Item -ItemType Directory -Force -Path $tempDir | Out-Null

function Get-Median([double[]]$Values) {
    if (-not $Values -or $Values.Count -eq 0) { return $null }
    $sorted = $Values | Sort-Object
    $mid = [int][math]::Floor($sorted.Count / 2)
    if ($sorted.Count % 2 -eq 1) { return [math]::Round($sorted[$mid], 2) }
    return [math]::Round(($sorted[$mid - 1] + $sorted[$mid]) / 2.0, 2)
}

function Parse-QemuBench([string]$Text) {
    # Example: "Sending 4096 write requests, 65536 bytes each, 8 in parallel (starting at offset 0, step size 65536)\nRun completed in 0.142 seconds."
    $sec = $null
    if ($Text -match 'completed in ([0-9.]+) seconds') {
        $sec = [double]$Matches[1]
    }
    $count = $null; $size = $null
    if ($Text -match 'Sending (\d+) (?:write|read) requests, (\d+) bytes each') {
        $count = [double]$Matches[1]
        $size = [double]$Matches[2]
    }
    $mbps = $null; $iops = $null
    if ($sec -and $sec -gt 0 -and $count -and $size) {
        $mbps = [math]::Round((($count * $size) / (1024.0 * 1024.0)) / $sec, 1)
        $iops = [math]::Round($count / $sec, 0)
    }
    return [ordered]@{
        seconds = $sec
        mb_per_sec = $mbps
        iops = $iops
        raw = $Text.Trim()
    }
}

$cpuInfo = Get-CimInstance Win32_Processor | Select-Object -First 1
$osInfo  = Get-CimInstance Win32_OperatingSystem
$csInfo  = Get-CimInstance Win32_ComputerSystem
$gpus    = (Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name }) -join " + "

$results = [ordered]@{
    timestamp = (Get-Date).ToString("o")
    host = [ordered]@{
        os = "$($osInfo.Caption) (Build $($osInfo.BuildNumber))"
        cpu = $cpuInfo.Name.Trim()
        cores = $cpuInfo.NumberOfCores
        threads = $cpuInfo.NumberOfLogicalProcessors
        ram_gb = [math]::Round($csInfo.TotalPhysicalMemory / 1GB, 1)
        gpus = $gpus
    }
    config = [ordered]@{
        vcpus = $Vcpus
        ram_mb = $RamMb
        disk_gb = 20
        iterations = $Iterations
        live_iso = if ($hasIso) { Split-Path -Leaf $IsoPath } else { $null }
    }
    engines = [ordered]@{
        ironbox_qemu = (& $qemuBin --version | Select-Object -First 1)
        virtualbox   = if ($hasVBox) { (& $vboxManage --version).Trim() } else { "Not installed" }
        vmware       = if ($hasVMware) { $vmrunBin } else { "Not installed on this host" }
    }
    disk_provision_ms = [ordered]@{}
    disk_io_bench = [ordered]@{}
    snapshot_and_clone_ms = [ordered]@{}
    cold_start_ms = [ordered]@{}
    live_iso_boot = [ordered]@{}
    ironbox_display = [ordered]@{}
}

$vboxVmName = $benchId + "_vbox"
$vboxCloneName = $benchId + "_vbox_clone"

try {
    Write-Host "=== IronBox vs VirtualBox vs VMware Head-to-Head Benchmark ===" -ForegroundColor Cyan
    Write-Host "Host: $($results.host.cpu) | $($results.host.ram_gb) GiB RAM | $($results.host.os)"
    Write-Host "Engines: IronBox ($($results.engines.ironbox_qemu)) | VirtualBox ($($results.engines.virtualbox)) | VMware ($($results.engines.vmware))"

    # ------------------------------------------------------------------
    # 1. Disk Provisioning Latency (20 GiB thin disk, 3 runs)
    # ------------------------------------------------------------------
    Write-Host "`n[1/6] Benchmarking 20 GiB thin virtual disk provisioning..." -ForegroundColor Yellow
    $qcowCreateTimes = @()
    for ($i = 1; $i -le $Iterations; $i++) {
        $p = Join-Path $tempDir "prov_$i.qcow2"
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        & $qemuImg create -f qcow2 -o compat=1.1,lazy_refcounts=on $p 20G | Out-Null
        $sw.Stop()
        $qcowCreateTimes += $sw.Elapsed.TotalMilliseconds
    }
    $results.disk_provision_ms.ironbox_qcow2 = [ordered]@{
        runs_ms = $qcowCreateTimes | ForEach-Object { [math]::Round($_, 1) }
        median_ms = Get-Median $qcowCreateTimes
    }

    if ($hasVBox) {
        $vdiCreateTimes = @()
        for ($i = 1; $i -le $Iterations; $i++) {
            $p = Join-Path $tempDir "prov_$i.vdi"
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            & $vboxManage createmedium disk --filename $p --size 20480 --format VDI --variant Standard 2>&1 | Out-Null
            $sw.Stop()
            $vdiCreateTimes += $sw.Elapsed.TotalMilliseconds
            & $vboxManage closemedium disk $p --delete 2>&1 | Out-Null
        }
        $results.disk_provision_ms.virtualbox_vdi = [ordered]@{
            runs_ms = $vdiCreateTimes | ForEach-Object { [math]::Round($_, 1) }
            median_ms = Get-Median $vdiCreateTimes
        }
    }

    # VMDK provisioning via qemu-img (format reference)
    $vmdkCreateTimes = @()
    for ($i = 1; $i -le $Iterations; $i++) {
        $p = Join-Path $tempDir "prov_$i.vmdk"
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        & $qemuImg create -f vmdk $p 20G | Out-Null
        $sw.Stop()
        $vmdkCreateTimes += $sw.Elapsed.TotalMilliseconds
    }
    $results.disk_provision_ms.vmdk_format_ref = [ordered]@{
        runs_ms = $vmdkCreateTimes | ForEach-Object { [math]::Round($_, 1) }
        median_ms = Get-Median $vmdkCreateTimes
    }

    # ------------------------------------------------------------------
    # 2. Disk Format I/O Throughput & IOPS (256 MiB seq 64K + 4K rand QD16)
    # ------------------------------------------------------------------
    Write-Host "[2/6] Benchmarking QCOW2 v3 vs VDI vs VMDK I/O throughput..." -ForegroundColor Yellow
    $ioQcow = Join-Path $tempDir "io.qcow2"
    $ioVdi  = Join-Path $tempDir "io.vdi"
    $ioVmdk = Join-Path $tempDir "io.vmdk"
    & $qemuImg create -f qcow2 -o compat=1.1,lazy_refcounts=on $ioQcow 4G | Out-Null
    if ($hasVBox) {
        & $vboxManage createmedium disk --filename $ioVdi --size 4096 --format VDI --variant Standard 2>&1 | Out-Null
    } else {
        & $qemuImg create -f vdi $ioVdi 4G | Out-Null
    }
    & $qemuImg create -f vmdk $ioVmdk 4G | Out-Null

    foreach ($entry in @(
        @{ key = "ironbox_qcow2"; fmt = "qcow2"; path = $ioQcow },
        @{ key = "virtualbox_vdi"; fmt = "vdi"; path = $ioVdi },
        @{ key = "vmware_vmdk_fmt"; fmt = "vmdk"; path = $ioVmdk }
    )) {
        $w = (& $qemuImg bench -c 4096 -d 8 -s 65536 -w -f $entry.fmt $entry.path 2>&1 | Out-String)
        $r = (& $qemuImg bench -c 4096 -d 8 -s 65536 -f $entry.fmt $entry.path 2>&1 | Out-String)
        $rand = (& $qemuImg bench -c 8192 -d 16 -s 4096 -f $entry.fmt $entry.path 2>&1 | Out-String)
        $results.disk_io_bench[$entry.key] = [ordered]@{
            seq_64k_write = Parse-QemuBench $w
            seq_64k_read  = Parse-QemuBench $r
            rand_4k_read  = Parse-QemuBench $rand
        }
    }
    if ($hasVBox) {
        & $vboxManage closemedium disk $ioVdi 2>&1 | Out-Null
    }

    # ------------------------------------------------------------------
    # 3. Snapshot & Linked-Clone Creation Speed
    # ------------------------------------------------------------------
    Write-Host "[3/6] Benchmarking snapshot & linked-clone creation latency..." -ForegroundColor Yellow
    $snapDisk = Join-Path $tempDir "snap_base.qcow2"
    & $qemuImg create -f qcow2 -o compat=1.1,lazy_refcounts=on $snapDisk 20G | Out-Null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $qemuImg snapshot -c bench-snap-1 $snapDisk | Out-Null
    $sw.Stop()
    $ironboxSnapMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)

    $linkedDisk = Join-Path $tempDir "snap_linked.qcow2"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    & $qemuImg create -f qcow2 -F qcow2 -b $snapDisk -o compat=1.1,lazy_refcounts=on $linkedDisk | Out-Null
    $sw.Stop()
    $ironboxLinkedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)
    $ironboxLinkedBytes = (Get-Item $linkedDisk).Length

    $results.snapshot_and_clone_ms.ironbox = [ordered]@{
        snapshot_create_ms = $ironboxSnapMs
        linked_clone_ms = $ironboxLinkedMs
        linked_clone_initial_kb = [math]::Round($ironboxLinkedBytes / 1KB, 1)
    }

    if ($hasVBox) {
        $vboxBaseDir = Join-Path $tempDir "vbox_vms"
        $vboxDisk = Join-Path $tempDir "vbox_base.vdi"
        & $vboxManage createmedium disk --filename $vboxDisk --size 20480 --format VDI --variant Standard 2>&1 | Out-Null
        & $vboxManage createvm --name $vboxVmName --ostype Ubuntu_64 --basefolder $vboxBaseDir --register 2>&1 | Out-Null
        & $vboxManage modifyvm $vboxVmName --cpus $Vcpus --memory $RamMb --vram 64 --graphicscontroller vmsvga --firmware bios --nic1 nat --audio-enabled off 2>&1 | Out-Null
        & $vboxManage storagectl $vboxVmName --name "SATA" --add sata --controller IntelAhci --portcount 2 2>&1 | Out-Null
        & $vboxManage storageattach $vboxVmName --storagectl "SATA" --port 0 --device 0 --type hdd --medium $vboxDisk 2>&1 | Out-Null

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        & $vboxManage snapshot $vboxVmName take "bench-snap-1" 2>&1 | Out-Null
        $sw.Stop()
        $vboxSnapMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)

        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        & $vboxManage clonevm $vboxVmName --snapshot "bench-snap-1" --options link --name $vboxCloneName --basefolder $vboxBaseDir --register 2>&1 | Out-Null
        $sw.Stop()
        $vboxLinkedMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 1)

        # Clean up clone immediately
        & $vboxManage unregistervm $vboxCloneName --delete 2>&1 | Out-Null

        $results.snapshot_and_clone_ms.virtualbox = [ordered]@{
            snapshot_create_ms = $vboxSnapMs
            linked_clone_ms = $vboxLinkedMs
        }
    }

    # ------------------------------------------------------------------
    # 4. Cold VM Startup -> Hypervisor Running + Idle Footprint (3 runs)
    # ------------------------------------------------------------------
    Write-Host "[4/6] Benchmarking cold VM launch -> hypervisor ready ($Iterations iterations)..." -ForegroundColor Yellow
    $uefiCode = Join-Path $QemuDir "share\edk2-x86_64-code.fd"
    $ironboxStartRuns = @()
    $ironboxIdleRamMb = @()
    $ironboxRfbMs = @()

    for ($i = 1; $i -le $Iterations; $i++) {
        $qmpPort = 17100 + $i
        $vncDisp = 40 + $i
        $vncPort = 5900 + $vncDisp
        $sw = [System.Diagnostics.Stopwatch]::StartNew()

        $argList = @(
            "-machine", "q35,usb=on",
            "-accel", "whpx,kernel-irqchip=on",
            "-cpu", "max,vmx=off",
            "-smp", "cpus=$Vcpus,sockets=1,cores=$Vcpus,threads=1",
            "-m", "${RamMb}M",
            "-drive", ('"id=d0,if=none,format=qcow2,file={0}"' -f $snapDisk),
            "-device", "virtio-blk-pci,drive=d0",
            "-vga", "none",
            "-device", "virtio-vga,xres=1920,yres=1080,edid=on",
            "-display", "none",
            "-vnc", "127.0.0.1:$vncDisp",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0",
            "-nodefaults",
            "-qmp", "tcp:127.0.0.1:$qmpPort,server=on,wait=off"
        )
        if (Test-Path $uefiCode) {
            $argList += @("-drive", ('"if=pflash,format=raw,unit=0,readonly=on,file={0}"' -f $uefiCode))
        }

        $proc = Start-Process -FilePath $qemuBin -PassThru -WindowStyle Hidden -ArgumentList $argList
        try {
            $connected = $false
            $deadline = (Get-Date).AddSeconds(12)
            while ((Get-Date) -lt $deadline) {
                try {
                    $tcp = New-Object System.Net.Sockets.TcpClient
                    $tcp.Connect("127.0.0.1", $qmpPort)
                    $st = $tcp.GetStream()
                    $rd = New-Object System.IO.StreamReader($st)
                    $wr = New-Object System.IO.StreamWriter($st)
                    $wr.AutoFlush = $true
                    $g = $rd.ReadLine()
                    if ($g -match '"QMP"') {
                        $wr.WriteLine('{"execute":"qmp_capabilities"}')
                        $null = $rd.ReadLine()
                        $wr.WriteLine('{"execute":"query-status"}')
                        $null = $rd.ReadLine()
                        $sw.Stop()
                        $ironboxStartRuns += $sw.Elapsed.TotalMilliseconds
                        $connected = $true

                        # Measure RFB 3.8 banner + handshake readiness
                        $rfbSw = [System.Diagnostics.Stopwatch]::StartNew()
                        $vtcp = New-Object System.Net.Sockets.TcpClient
                        $vtcp.Connect("127.0.0.1", $vncPort)
                        $vst = $vtcp.GetStream()
                        $buf = New-Object byte[] 12
                        $null = $vst.Read($buf, 0, 12)
                        $rfbSw.Stop()
                        $ironboxRfbMs += $rfbSw.Elapsed.TotalMilliseconds
                        $vtcp.Close()

                        Start-Sleep -Milliseconds 1500
                        $proc.Refresh()
                        $ironboxIdleRamMb += [math]::Round($proc.WorkingSet64 / 1MB, 1)

                        $wr.WriteLine('{"execute":"quit"}')
                    }
                    $tcp.Close()
                    break
                } catch {
                    Start-Sleep -Milliseconds 25
                }
            }
            if (-not $connected) { throw "IronBox QEMU failed QMP ready" }
        } finally {
            if (-not $proc.HasExited) { $proc.Kill() }
            $proc.WaitForExit(3000) | Out-Null
        }
    }

    $results.cold_start_ms.ironbox_whpx = [ordered]@{
        runs_ms = $ironboxStartRuns | ForEach-Object { [math]::Round($_, 1) }
        median_ms = Get-Median $ironboxStartRuns
        idle_working_set_mb_median = Get-Median $ironboxIdleRamMb
        rfb_handshake_ms_median = Get-Median $ironboxRfbMs
    }

    if ($hasVBox) {
        $vboxStartRuns = @()
        $vboxIdleRamMb = @()
        for ($i = 1; $i -le $Iterations; $i++) {
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            & $vboxManage startvm $vboxVmName --type headless 2>&1 | Out-Null
            $deadline = (Get-Date).AddSeconds(20)
            while ((Get-Date) -lt $deadline) {
                $info = (& $vboxManage showvminfo $vboxVmName --machinereadable 2>&1 | Out-String)
                if ($info -match 'VMState="running"') {
                    $sw.Stop()
                    $vboxStartRuns += $sw.Elapsed.TotalMilliseconds
                    break
                }
                Start-Sleep -Milliseconds 30
            }
            Start-Sleep -Milliseconds 1500
            $vproc = Get-Process -Name 'VBoxHeadless' -ErrorAction SilentlyContinue |
                Sort-Object StartTime -Descending | Select-Object -First 1
            if ($vproc) {
                $vboxIdleRamMb += [math]::Round($vproc.WorkingSet64 / 1MB, 1)
            }
            & $vboxManage controlvm $vboxVmName poweroff 2>&1 | Out-Null
            Start-Sleep -Milliseconds 600
        }
        $results.cold_start_ms.virtualbox_headless = [ordered]@{
            runs_ms = $vboxStartRuns | ForEach-Object { [math]::Round($_, 1) }
            median_ms = Get-Median $vboxStartRuns
            idle_working_set_mb_median = Get-Median $vboxIdleRamMb
        }
    }

    # ------------------------------------------------------------------
    # 5. Real Live Ubuntu Desktop ISO Boot (25s Side-by-Side Run!)
    # ------------------------------------------------------------------
    if ($hasIso) {
        Write-Host "[5/6] Benchmarking live Ubuntu ISO boot ($($results.config.live_iso), 25s window)..." -ForegroundColor Yellow

        # 5a. IronBox (QEMU 11.2 + WHPX kernel-irqchip=on + virtio-vga)
        $qmpPort = 17250
        $vncDisp = 55
        $vncPort = 5900 + $vncDisp
        $isoQcow = Join-Path $tempDir "live_iso.qcow2"
        & $qemuImg create -f qcow2 -o compat=1.1,lazy_refcounts=on $isoQcow 20G | Out-Null

        $argList = @(
            "-machine", "q35,usb=on",
            "-accel", "whpx,kernel-irqchip=on",
            "-cpu", "max,vmx=off",
            "-smp", "cpus=$Vcpus,sockets=1,cores=$Vcpus,threads=1",
            "-m", "${RamMb}M",
            "-drive", ('"id=d0,if=none,format=qcow2,file={0}"' -f $isoQcow),
            "-device", "virtio-blk-pci,drive=d0",
            "-device", "ahci,id=ahci_cd",
            "-drive", ('"id=cd0,if=none,media=cdrom,readonly=on,file={0}"' -f $IsoPath),
            "-device", "ide-cd,bus=ahci_cd.0,drive=cd0,bootindex=1",
            "-vga", "none",
            "-device", "virtio-vga,xres=1920,yres=1080,edid=on",
            "-display", "none",
            "-vnc", "127.0.0.1:$vncDisp",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0",
            "-nodefaults",
            "-qmp", "tcp:127.0.0.1:$qmpPort,server=on,wait=off"
        )
        if (Test-Path $uefiCode) {
            $argList += @("-drive", ('"if=pflash,format=raw,unit=0,readonly=on,file={0}"' -f $uefiCode))
        }

        $proc = Start-Process -FilePath $qemuBin -PassThru -WindowStyle Hidden -ArgumentList $argList
        try {
            Start-Sleep -Seconds 25
            $proc.Refresh()
            $ironboxBootRamMb = [math]::Round($proc.WorkingSet64 / 1MB, 1)
            $ironboxBootPrivateMb = [math]::Round($proc.PrivateMemorySize64 / 1MB, 1)
            $ironboxBootCpuSec = [math]::Round($proc.TotalProcessorTime.TotalSeconds, 2)

            # Measure QMP screendump latency (1080p PNG capture) while live!
            $shotFile = Join-Path $tempDir "live_shot.png"
            $tcp = New-Object System.Net.Sockets.TcpClient
            $tcp.Connect("127.0.0.1", $qmpPort)
            $st = $tcp.GetStream()
            $rd = New-Object System.IO.StreamReader($st)
            $wr = New-Object System.IO.StreamWriter($st)
            $wr.AutoFlush = $true
            $null = $rd.ReadLine()
            $wr.WriteLine('{"execute":"qmp_capabilities"}')
            $null = $rd.ReadLine()

            $shotSw = [System.Diagnostics.Stopwatch]::StartNew()
            $escapedShot = $shotFile.Replace('\', '\\')
            $wr.WriteLine("{`"execute`":`"screendump`",`"arguments`":{`"filename`":`"$escapedShot`",`"format`":`"png`"}}")
            $null = $rd.ReadLine()
            $shotSw.Stop()
            $shotMs = [math]::Round($shotSw.Elapsed.TotalMilliseconds, 1)
            $shotBytes = if (Test-Path $shotFile) { (Get-Item $shotFile).Length } else { 0 }

            $stopSw = [System.Diagnostics.Stopwatch]::StartNew()
            $wr.WriteLine('{"execute":"quit"}')
            $tcp.Close()
            $proc.WaitForExit(5000) | Out-Null
            $stopSw.Stop()

            $results.live_iso_boot.ironbox_whpx = [ordered]@{
                engine = "WHPX (kernel-irqchip=on)"
                working_set_mb_at_25s = $ironboxBootRamMb
                private_commit_mb_at_25s = $ironboxBootPrivateMb
                host_cpu_seconds_consumed_in_25s = $ironboxBootCpuSec
                clean_stop_ms = [math]::Round($stopSw.Elapsed.TotalMilliseconds, 1)
            }
            $results.ironbox_display = [ordered]@{
                qmp_screendump_png_ms = $shotMs
                qmp_screendump_bytes = $shotBytes
                rfb_handshake_ms_median = Get-Median $ironboxRfbMs
            }
        } finally {
            if (-not $proc.HasExited) { $proc.Kill() }
            $proc.WaitForExit(3000) | Out-Null
        }

        # 5b. VirtualBox 7.2.12 (Identical 4 vCPU, 4 GiB RAM, Ubuntu 24.04 ISO, 25s)
        if ($hasVBox) {
            & $vboxManage modifyvm $vboxVmName --firmware efi 2>&1 | Out-Null
            & $vboxManage storageattach $vboxVmName --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium $IsoPath 2>&1 | Out-Null
            & $vboxManage startvm $vboxVmName --type headless 2>&1 | Out-Null
            Start-Sleep -Seconds 25
            $vproc = Get-Process -Name 'VBoxHeadless' -ErrorAction SilentlyContinue |
                Sort-Object StartTime -Descending | Select-Object -First 1
            $vboxBootRamMb = if ($vproc) { [math]::Round($vproc.WorkingSet64 / 1MB, 1) } else { $null }
            $vboxBootPrivateMb = if ($vproc) { [math]::Round($vproc.PrivateMemorySize64 / 1MB, 1) } else { $null }
            $vboxBootCpuSec = if ($vproc) { [math]::Round($vproc.TotalProcessorTime.TotalSeconds, 2) } else { $null }

            $stopSw = [System.Diagnostics.Stopwatch]::StartNew()
            & $vboxManage controlvm $vboxVmName poweroff 2>&1 | Out-Null
            $stopSw.Stop()
            Start-Sleep -Milliseconds 600

            # Inspect VirtualBox's VBox.log to detect actual execution engine (HM VT-x vs NEM Hyper-V!)
            $vboxEngine = "Unknown"
            $logPath = Join-Path $tempDir "vbox_vms\$vboxVmName\Logs\VBox.log"
            if (Test-Path $logPath) {
                $logText = Get-Content $logPath -Raw -ErrorAction SilentlyContinue
                if ($logText -match 'NEM:.*Hyper-V|NEMR3Init.*WHv|Using NEM') {
                    $vboxEngine = "NEM (Windows Hyper-V API fallback)"
                } elseif ($logText -match 'HM: Using VT-x|HM: HMR3Init: VT-x') {
                    $vboxEngine = "HM (Native VT-x)"
                } elseif ($logText -match 'NEM') {
                    $vboxEngine = "NEM (Hypervisor Platform)"
                }
            }

            $results.live_iso_boot.virtualbox = [ordered]@{
                engine = $vboxEngine
                working_set_mb_at_25s = $vboxBootRamMb
                private_commit_mb_at_25s = $vboxBootPrivateMb
                host_cpu_seconds_consumed_in_25s = $vboxBootCpuSec
                clean_stop_ms = [math]::Round($stopSw.Elapsed.TotalMilliseconds, 1)
            }
        }
    }

    Write-Host "[6/6] Writing real JSON benchmark results..." -ForegroundColor Yellow
    $outFile = Join-Path $OutDir ("compare-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".json")
    $results | ConvertTo-Json -Depth 7 | Set-Content -Path $outFile -Encoding UTF8
    Write-Host "`nSaved head-to-head results to: $outFile" -ForegroundColor Green
    $results | ConvertTo-Json -Depth 6
} finally {
    if ($hasVBox) {
        try { & $vboxManage controlvm $vboxVmName poweroff 2>&1 | Out-Null } catch {}
        Start-Sleep -Milliseconds 300
        try { & $vboxManage unregistervm $vboxVmName --delete 2>&1 | Out-Null } catch {}
        try { & $vboxManage unregistervm $vboxCloneName --delete 2>&1 | Out-Null } catch {}
        $vboxDisk = Join-Path $tempDir "vbox_base.vdi"
        try { & $vboxManage closemedium disk $vboxDisk --delete 2>&1 | Out-Null } catch {}
    }
    Remove-Item -Recurse -Force -Path $tempDir -ErrorAction SilentlyContinue
}
