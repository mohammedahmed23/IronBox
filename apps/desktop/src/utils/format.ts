export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, idx);
  return `${value >= 100 || idx === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[idx]}`;
}

export function formatRamMb(ramMb: number): string {
  if (ramMb >= 1024 && ramMb % 1024 === 0) {
    return `${ramMb / 1024} GiB`;
  }
  if (ramMb >= 1024) {
    return `${(ramMb / 1024).toFixed(1)} GiB`;
  }
  return `${ramMb} MiB`;
}

export function formatUptime(seconds: number): string {
  if (seconds <= 0) return "—";
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

export function formatTimestamp(iso: string): string {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function osProfileLabel(id: string): string {
  const map: Record<string, string> = {
    kali_linux: "Kali Linux",
    ubuntu: "Ubuntu",
    debian: "Debian",
    fedora: "Fedora",
    arch_linux: "Arch Linux",
    parrot_os: "Parrot OS",
    windows10: "Windows 10",
    windows11: "Windows 11",
    windows_server: "Windows Server",
    custom_linux: "Custom Linux",
    custom_other: "Custom OS",
  };
  return map[id] ?? id;
}
