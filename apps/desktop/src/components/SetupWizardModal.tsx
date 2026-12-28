import { CheckCircle2, Copy, RefreshCw, XCircle } from "lucide-react";
import { api } from "../api/client";
import type { HostDiagnosticsReport } from "../api/types";

interface SetupWizardModalProps {
  diagnostics: HostDiagnosticsReport;
  onRefresh: () => Promise<void>;
  onDismiss: () => Promise<void>;
  notify: (kind: "info" | "success" | "error", msg: string) => void;
}

export function SetupWizardModal({
  diagnostics,
  onRefresh,
  onDismiss,
  notify,
}: SetupWizardModalProps) {
  const whpxReady = diagnostics.hardware_acceleration_ready;
  const qemuReady = Boolean(diagnostics.qemu.qemu_system_x86_64);
  const imgReady = Boolean(diagnostics.qemu.qemu_img);
  const ovmfReady = Boolean(diagnostics.qemu.firmware.ovmf_code);
  const swtpmReady = Boolean(diagnostics.qemu.swtpm);
  const allCoreReady = whpxReady && qemuReady && imgReady;

  const setupCmd = "winget install -e --id SoftwareFreedomConservancy.QEMU";

  return (
    <div className="modal-backdrop">
      <div className="modal-card stack" style={{ maxWidth: 620 }}>
        <div className="row" style={{ gap: 12 }}>
          <div className="brand-mark">
            <img src="/ironbox-logo.svg" alt="IronBox" width={34} height={34} draggable={false} />
          </div>
          <div>
            <h3 style={{ margin: 0, fontSize: 18 }}>IronBox First-Run Setup Assistant</h3>
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
              Verifies Windows Hypervisor Platform (WHPX), QEMU, UEFI firmware, and optional vTPM 2.0
            </div>
          </div>
        </div>

        <div className="stack" style={{ gap: 8 }}>
          {[
            {
              ok: whpxReady,
              label: "Hardware Virtualization (Windows Hypervisor Platform / KVM)",
              detail: diagnostics.whpx_probe.detail,
            },
            {
              ok: qemuReady && imgReady,
              label: "QEMU Hypervisor & Disk Engine (qemu-system-x86_64 + qemu-img)",
              detail:
                diagnostics.qemu.qemu_version ??
                "Not detected — install official QEMU for Windows or configure path in Preferences.",
            },
            {
              ok: ovmfReady,
              label: "EDK2 / OVMF UEFI Firmware",
              detail:
                diagnostics.qemu.firmware.ovmf_code ??
                "Not detected — required for modern UEFI VMs (Legacy BIOS still works).",
            },
            {
              ok: swtpmReady,
              label: "Virtual TPM 2.0 Emulator (swtpm — Optional for Windows 11)",
              detail:
                diagnostics.qemu.swtpm ??
                "Optional: install via MSYS2 if you plan to install unmodified Windows 11 ISOs.",
            },
          ].map((item, idx) => (
            <div
              key={idx}
              className="row"
              style={{
                padding: "10px 12px",
                borderRadius: "var(--radius-sm)",
                background: "var(--bg-input)",
                border: "1px solid var(--border-subtle)",
                alignItems: "flex-start",
                gap: 10,
              }}
            >
              {item.ok ? (
                <CheckCircle2 size={17} color="var(--emerald)" style={{ flexShrink: 0, marginTop: 1 }} />
              ) : (
                <XCircle
                  size={17}
                  color={idx === 3 ? "var(--amber)" : "var(--rose)"}
                  style={{ flexShrink: 0, marginTop: 1 }}
                />
              )}
              <div style={{ minWidth: 0 }}>
                <div style={{ fontWeight: 600, fontSize: 13 }}>{item.label}</div>
                <div
                  className="mono"
                  style={{ fontSize: 11.5, color: "var(--text-secondary)", wordBreak: "break-all" }}
                >
                  {item.detail}
                </div>
              </div>
            </div>
          ))}
        </div>

        {!qemuReady && (
          <div className="banner banner-info stack" style={{ gap: 8 }}>
            <div style={{ fontSize: 12.5 }}>
              Install official QEMU on Windows 11 via PowerShell, then click <strong>Re-Scan</strong>:
            </div>
            <div className="row" style={{ justifyContent: "space-between", width: "100%" }}>
              <code className="mono" style={{ fontSize: 12 }}>
                {setupCmd}
              </code>
              <button
                className="btn btn-sm"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(setupCmd);
                    notify("success", "Copied winget install command.");
                  } catch {
                    notify("error", "Clipboard write failed — copy the command manually.");
                  }
                }}
              >
                <Copy size={12} /> Copy
              </button>
            </div>
          </div>
        )}

        <div className="row" style={{ justifyContent: "space-between", paddingTop: 6 }}>
          <button
            className="btn"
            onClick={async () => {
              await onRefresh();
              notify("info", "Re-scanned host virtualization environment.");
            }}
          >
            <RefreshCw size={14} /> Re-Scan Host
          </button>
          <div className="row" style={{ gap: 8 }}>
            <button
              className="btn btn-primary"
              onClick={async () => {
                try {
                  const prefs = await api.getPreferences();
                  await api.savePreferences({ ...prefs, first_run_dismissed: true });
                } catch {
                  // ignore
                }
                await onDismiss();
              }}
            >
              {allCoreReady ? "Start Using IronBox" : "Continue Anyway"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
