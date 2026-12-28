import type { OsGuestProfileId } from "../api/types";

interface OsVisualMeta {
  short: string;
  bg: string;
  fg: string;
  accent: string;
  tagline: string;
}

const OS_VISUALS: Record<OsGuestProfileId, OsVisualMeta> = {
  kali_linux: {
    short: "KL",
    bg: "linear-gradient(145deg, #172a46, #0d1a2e)",
    fg: "#60a5fa",
    accent: "#3b82f6",
    tagline: "Security & Pentesting",
  },
  parrot_os: {
    short: "PO",
    bg: "linear-gradient(145deg, #10323c, #0a1f26)",
    fg: "#22d3ee",
    accent: "#06b6d4",
    tagline: "Privacy & Security Lab",
  },
  ubuntu: {
    short: "UB",
    bg: "linear-gradient(145deg, #3c1f18, #24120e)",
    fg: "#fb923c",
    accent: "#f97316",
    tagline: "Linux Desktop & Server",
  },
  debian: {
    short: "DB",
    bg: "linear-gradient(145deg, #3b1826, #230d16)",
    fg: "#fb7185",
    accent: "#f43f5e",
    tagline: "Stable Linux Foundation",
  },
  fedora: {
    short: "FD",
    bg: "linear-gradient(145deg, #182b4d, #0f1b33)",
    fg: "#60a5fa",
    accent: "#2563eb",
    tagline: "Modern Linux Workstation",
  },
  arch_linux: {
    short: "AR",
    bg: "linear-gradient(145deg, #123142, #0b1e29)",
    fg: "#38bdf8",
    accent: "#0ea5e9",
    tagline: "Minimal Rolling Linux",
  },
  windows11: {
    short: "W11",
    bg: "linear-gradient(145deg, #152d4f, #0d1d36)",
    fg: "#7dd3fc",
    accent: "#0ea5e9",
    tagline: "Windows Desktop (UEFI + TPM)",
  },
  windows10: {
    short: "W10",
    bg: "linear-gradient(145deg, #182c45, #101e30)",
    fg: "#93c5fd",
    accent: "#3b82f6",
    tagline: "Windows Desktop",
  },
  windows_server: {
    short: "WS",
    bg: "linear-gradient(145deg, #252247, #171530)",
    fg: "#c4b5fd",
    accent: "#8b5cf6",
    tagline: "Enterprise & AD Labs",
  },
  custom_linux: {
    short: "LX",
    bg: "linear-gradient(145deg, #1c2c27, #111c19)",
    fg: "#6ee7b7",
    accent: "#10b981",
    tagline: "Generic 64-bit Linux",
  },
  custom_other: {
    short: "OS",
    bg: "linear-gradient(145deg, #272c38, #191d26)",
    fg: "#cbd5e1",
    accent: "#94a3b8",
    tagline: "BSD, Appliance or Legacy",
  },
};

export function getOsVisual(id: OsGuestProfileId): OsVisualMeta {
  return OS_VISUALS[id] ?? OS_VISUALS.custom_other;
}

export function OsAvatar({
  os,
  size = "md",
}: {
  os: OsGuestProfileId;
  size?: "sm" | "md";
}) {
  const meta = getOsVisual(os);
  return (
    <div
      className={`os-avatar ${size === "sm" ? "sm" : ""}`}
      style={{ background: meta.bg, color: meta.fg }}
      aria-hidden="true"
    >
      {meta.short}
    </div>
  );
}
