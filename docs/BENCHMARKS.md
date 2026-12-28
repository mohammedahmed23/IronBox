# IronBox Performance Benchmark Report

All measurements below were collected **live** on a Windows 11 development workstation using [scripts/benchmark_compare.ps1](../scripts/benchmark_compare.ps1) with identical ephemeral VM specs (`4 vCPU`, `4096 MiB RAM`, `20 GiB` thin disk, `3 iterations` per latency test).

> **Honesty note:** No metrics are fabricated. **VMware Workstation (`vmrun.exe`) is not installed on this host**, so live VMware runtime metrics are marked *Not installed*. For disk format reference only, a sparse `.vmdk` file was tested through `qemu-img` (which is slower than VMware's native disk engine on sparse writes and is clearly noted below).

## Test Hardware & Software

| Component | Measured Value |
|---|---|
| **Host OS** | Microsoft Windows 11 Pro (Build 26300) |
| **CPU** | Intel Core i7-14650HX (16 cores / 24 logical threads) |
| **RAM** | 31.7 GiB (`34,070,192,128` bytes) |
| **GPUs** | Intel UHD Graphics + NVIDIA GeForce RTX 4060 Laptop GPU |
| **IronBox Engine** | QEMU 11.2.0 (`whpx,kernel-irqchip=on`) + QCOW2 v3 + `virtio-vga` |
| **VirtualBox Engine** | Oracle VirtualBox `7.2.12r174389` (executed under `NEM` Windows Hyper-V API fallback) |
| **VMware Workstation** | Not installed on this host |
| **Live ISO Tested** | `ubuntu-24.04.4-desktop-amd64.iso` (UEFI, 4 vCPU, 4096 MiB RAM) |

---

## Head-to-Head Measured Results

### 1. VM Lifecycle, Provisioning & Snapshots (Lower is Better)

| Metric | IronBox (QEMU 11.2 + WHPX) | VirtualBox 7.2.12 | VMware Workstation | Delta (IronBox vs VBox) |
|---|---:|---:|---:|---|
| **Cold VM Launch → Running** *(median of 3)* | **525.0 ms** *(571 / 525 / 515)* | 7,173.6 ms *(7784 / 7174 / 7104)* | *Not installed* | **13.7× faster** |
| **Clean Power-Off Latency** | **114.9 ms** | 272.1 ms | *Not installed* | **2.4× faster** |
| **20 GiB Thin Disk Provisioning** *(median of 3)* | **23.3 ms** (QCOW2 v3) | 27.2 ms (VDI) | *Not installed* *(15.9 ms `qemu-img` VMDK ref)* | **1.17× faster** |
| **Offline Snapshot Creation** | **22.4 ms** | 45.1 ms | *Not installed* | **2.0× faster** |
| **Linked Clone Creation** | **28.8 ms** *(192.5 KiB initial)* | 45.2 ms | *Not installed* | **1.57× faster** |

### 2. Disk Format I/O Throughput (`qemu-img bench`, Host NVMe + Page Cache — Higher is Better)

Workload: `256 MiB` sequential 64K (QD8) write & read, plus `8192 × 4K` random reads (QD16).

| Workload | IronBox QCOW2 v3 (`lazy_refcounts=on`) | VirtualBox VDI | VMDK *(via `qemu-img`, not native VMware)* | Notes |
|---|---:|---:|---:|---|
| **64K Seq Write (QD8)** | **2,844.4 MiB/s** (`45,511 IOPS`, 0.090s) | 1,561.0 MiB/s (`24,976 IOPS`, 0.164s) | 29.4 MiB/s *(sync grain flush in qemu-img)* | **IronBox 1.82× faster** than VDI |
| **64K Seq Read (QD8)** | 615.4 MiB/s (`9,846 IOPS`, 0.416s) | **4,266.7 MiB/s** (`68,267 IOPS`, 0.060s) | 1,113.0 MiB/s (`17,809 IOPS`, 0.230s) | VDI 1-level 1 MiB map wins hot seq read |
| **4K Random Read (QD16)** | **888.9 MiB/s** (`227,556 IOPS`, 0.036s) | 842.1 MiB/s (`215,579 IOPS`, 0.038s) | 761.9 MiB/s (`195,048 IOPS`, 0.042s) | **IronBox +5.6% IOPS** vs VDI |

### 3. Live Ubuntu 24.04.4 ISO Boot (4 vCPU, 4096 MiB RAM, 25-Second Window)

| Metric | IronBox (QEMU 11.2 + WHPX) | VirtualBox 7.2.12 | Interpretation |
|---|---:|---:|---|
| **Active Hypervisor Engine** | **WHPX (`kernel-irqchip=on`)** | **NEM (Hyper-V API fallback)** | Verified via `VBox.log`: Windows 11 Hyper-V/WHPX forces VirtualBox into NEM ("green turtle") mode |
| **Idle Working-Set RAM (at 1.5s)** | **109.8 MiB** | 110.6 MiB | Virtually identical idle hypervisor footprint |
| **Working-Set RAM at `t = 25s` Boot** | **123.7 MiB** *(4,233 MiB commit)* | 721.1 MiB *(4,221.7 MiB commit)* | QEMU demand-pages lazily as guest touches RAM |
| **Host CPU Time Consumed in 25s** | **25.69 CPU-sec** | 32.19 CPU-sec | VirtualBox NEM used **25.3% more host CPU** over the same 25s window |

### 4. IronBox Embedded Display & Control Latency

| Metric | Measured Value |
|---|---|
| **Local RFB 3.8 Handshake (Loopback)** | **0.58 ms** *(median of 3)* |
| **QMP Live PNG Screendump (`screendump`)** | **27.1 ms** |

---

## Honest Architectural Comparison: IronBox vs VirtualBox vs VMware Workstation

| Capability | IronBox | VirtualBox 7.2 | VMware Workstation Pro |
|---|---|---|---|
| **Windows 11 WHPX / Hyper-V Coexistence** | Native `whpx,kernel-irqchip=on` | Falls back to slower `NEM` mode when Hyper-V/VBS is active | Native WHP/Hyper-V backend (mature) |
| **Cold Boot & Automation Speed** | **~0.52s** to running | ~7.2s to running | Fast (~1–2s typical) |
| **3D GPU Acceleration on Windows Guests** | **Not yet** (2D `virtio-vga` + CPU llvmpipe/WARP; Linux KVM VirGL ready) | Basic VMSVGA 3D (D3D9/OpenGL) | **Industry-leading** DX11 / OpenGL 4.3 SVGA3D |
| **Live RAM Snapshots on Windows WHPX** | Offline QCOW2 only on WHPX *(upstream QEMU limitation)* | Supported | Supported |
| **Air-Gapped Cyber Lab Switch + DHCP + Live `.pcap`** | **Built-in** (pure Rust, zero admin rights, 1-click Wireshark capture) | Host-only/Internal (no built-in 1-click PCAP UI) | Custom VMnet (requires admin driver install) |
| **Security Architecture & Ownership** | **Loopback-only, CSPRNG WS auth, SHA-256 audit chain, Win32 Job guards, 100% yours** | GPLv3 + proprietary Extension Pack | Closed-source proprietary (Broadcom) |

## Re-Running the Benchmark (Including VMware Workstation)

```powershell
cd path\to\IronBox
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\benchmark_compare.ps1 -Iterations 3
```
