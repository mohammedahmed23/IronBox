import { Check, Copy, ExternalLink, Wrench } from "lucide-react";
import { useState } from "react";
import { api } from "../api/client";
import type { VmWithStatus } from "../api/types";

interface GuestToolsModalProps {
  vm: VmWithStatus;
  onAttachIso?: (vmId: string, path: string) => Promise<void>;
  onClose: () => void;
  notify: (kind: "info" | "success" | "error", msg: string) => void;
}

export function GuestToolsModal({ vm, onAttachIso, onClose, notify }: GuestToolsModalProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const isWindows = ["windows10", "windows11", "windows_server"].includes(vm.config.os_profile);
  const sharePort = vm.runtime.share_port;

  const linuxInstallCmd =
    vm.config.os_profile === "fedora"
      ? "sudo dnf install -y spice-vdagent qemu-guest-agent && sudo systemctl enable --now qemu-guest-agent"
      : vm.config.os_profile === "arch_linux"
      ? "sudo pacman -S --noconfirm spice-vdagent qemu-guest-agent && sudo systemctl enable --now spice-vdagentd qemu-guest-agent"
      : "sudo apt update && sudo apt install -y spice-vdagent qemu-guest-agent && sudo systemctl enable --now qemu-guest-agent";

  async function copyText(id: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      notify("success", "Copied command to clipboard.");
      window.setTimeout(() => setCopiedId(null), 2000);
    } catch {
      notify("error", "Clipboard write failed.");
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal-card stack" style={{ maxWidth: 620 }}>
        <div className="row" style={{ gap: 12 }}>
          <div
            style={{
              width: 40,
              height: 40,
              borderRadius: 10,
              background: "var(--accent-soft)",
              color: "var(--accent)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              flexShrink: 0,
            }}
          >
            <Wrench size={20} />
          </div>
          <div>
            <h3 style={{ margin: 0, fontSize: 17.5 }}>Guest Integration Tools</h3>
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
              Unlock clipboard sync, live guest IP telemetry, direct file drop, and crisp auto-resize
              inside &ldquo;{vm.config.name}&rdquo;
            </div>
          </div>
        </div>

        {isWindows ? (
          <div className="stack" style={{ gap: 12 }}>
            <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
              For Windows guests, install Fedora&apos;s official WHQL-signed{" "}
              <span className="mono">virtio-win-guest-tools.exe</span> (includes{" "}
              <span className="mono">viogpudo</span> dynamic resolution,{" "}
              <span className="mono">spice-vdagent</span> clipboard, and{" "}
              <span className="mono">qemu-ga</span> guest telemetry).
            </p>
            <div className="row-wrap" style={{ gap: 8 }}>
              <button
                className="btn btn-primary"
                onClick={() =>
                  api
                    .openVirtioWinDownload()
                    .then(() => notify("info", "Opened official Fedora virtio-win.iso download."))
                    .catch((e) => notify("error", String(e)))
                }
              >
                <ExternalLink size={14} /> Download Official virtio-win.iso
              </button>
              <button
                className="btn"
                onClick={async () => {
                  const iso = await api.pickIsoFile();
                  if (!iso) return;
                  try {
                    if (onAttachIso) {
                      await onAttachIso(vm.config.id, iso);
                    } else {
                      await api.attachIso(vm.config.id, iso);
                      notify("success", "Mounted virtio-win ISO into guest CD-ROM.");
                    }
                  } catch (e) {
                    notify("error", String(e));
                  }
                }}
              >
                Mount Downloaded ISO Now
              </button>
            </div>
          </div>
        ) : (
          <div className="stack" style={{ gap: 10 }}>
            <div style={{ fontSize: 13.5, color: "var(--text-secondary)" }}>
              Run this single command inside your Linux guest terminal to enable bidirectional
              clipboard (<span className="mono">spice-vdagent</span>) and live guest IP / direct
              file-drop telemetry (<span className="mono">qemu-guest-agent</span>):
            </div>
            <div className="log-terminal" style={{ maxHeight: 110, userSelect: "all" }}>
              {linuxInstallCmd}
            </div>
            <div>
              <button
                className="btn btn-sm btn-primary"
                onClick={() => copyText("linux-cmd", linuxInstallCmd)}
              >
                {copiedId === "linux-cmd" ? <Check size={13} /> : <Copy size={13} />}
                {copiedId === "linux-cmd" ? "Copied!" : "Copy Install Command"}
              </button>
            </div>
          </div>
        )}

        {sharePort && (
          <div
            style={{
              padding: "12px 14px",
              borderRadius: "var(--radius-sm)",
              background: "var(--bg-input)",
              border: "1px solid var(--border-subtle)",
              fontSize: 12.5,
            }}
            className="stack"
          >
            <strong>Host ↔ Guest Shared Folders (Live on this VM)</strong>
            <div style={{ color: "var(--text-secondary)" }}>
              Open inside the guest browser or file manager (NAT gateway{" "}
              <span className="mono">10.0.2.2</span>):
            </div>
            <div className="row-wrap" style={{ justifyContent: "space-between" }}>
              <span className="mono" style={{ color: "var(--accent)" }}>
                http://10.0.2.2:{sharePort}/
              </span>
              <button
                className="btn btn-sm"
                onClick={() => copyText("share-url", `http://10.0.2.2:${sharePort}/`)}
              >
                {copiedId === "share-url" ? <Check size={12} /> : <Copy size={12} />} Copy URL
              </button>
            </div>
            <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
              {isWindows
                ? `Windows Drive Mount: net use Z: http://10.0.2.2:${sharePort}\\dropzone`
                : `Linux Files Mount: dav://10.0.2.2:${sharePort}/dropzone`}
            </div>
          </div>
        )}

        <div className="row" style={{ justifyContent: "flex-end" }}>
          <button className="btn btn-primary" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
