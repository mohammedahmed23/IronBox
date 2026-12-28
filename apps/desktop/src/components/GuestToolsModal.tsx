import { Check, Copy, ExternalLink, Eye, EyeOff, Lock, Monitor, Wrench } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { ShareSessionTicket, VmWithStatus } from "../api/types";
import { LINUX_XFCE_AUTORESIZE_SETUP_CMD } from "../utils/displayResolutions";

interface GuestToolsModalProps {
  vm: VmWithStatus;
  onAttachIso?: (vmId: string, path: string) => Promise<void>;
  onClose: () => void;
  notify: (kind: "info" | "success" | "error", msg: string) => void;
}

export function GuestToolsModal({ vm, onAttachIso, onClose, notify }: GuestToolsModalProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [shareTicket, setShareTicket] = useState<ShareSessionTicket | null>(null);
  const [showPassword, setShowPassword] = useState(false);

  const isWindows = ["windows10", "windows11", "windows_server"].includes(vm.config.os_profile);
  const sharePort = vm.runtime.share_port;

  useEffect(() => {
    if (!sharePort) {
      setShareTicket(null);
      return;
    }
    let cancelled = false;
    api
      .getShareSession(vm.config.id)
      .then((t) => {
        if (!cancelled) setShareTicket(t);
      })
      .catch(() => {
        if (!cancelled) setShareTicket(null);
      });
    return () => {
      cancelled = true;
    };
  }, [vm.config.id, sharePort]);

  const linuxInstallCmd =
    vm.config.os_profile === "fedora"
      ? "sudo dnf install -y spice-vdagent qemu-guest-agent && sudo systemctl enable --now qemu-guest-agent"
      : vm.config.os_profile === "arch_linux"
      ? "sudo pacman -S --noconfirm spice-vdagent qemu-guest-agent && sudo systemctl enable --now spice-vdagentd qemu-guest-agent"
      : "sudo apt update && sudo apt install -y spice-vdagent qemu-guest-agent && sudo systemctl enable --now qemu-guest-agent";

  async function copyText(id: string, text: string, label = "Copied to clipboard.") {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      notify("success", label);
      window.setTimeout(() => setCopiedId(null), 2000);
    } catch {
      notify("error", "Clipboard write failed.");
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal-card stack" style={{ maxWidth: 640 }}>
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
                onClick={() => copyText("linux-cmd", linuxInstallCmd, "Copied install command.")}
              >
                {copiedId === "linux-cmd" ? <Check size={13} /> : <Copy size={13} />}
                {copiedId === "linux-cmd" ? "Copied!" : "Copy Install Command"}
              </button>
            </div>

            <div
              style={{
                padding: "11px 13px",
                borderRadius: "var(--radius-sm)",
                background: "var(--bg-input)",
                border: "1px solid var(--border-subtle)",
                fontSize: 12.5,
              }}
              className="stack"
            >
              <div className="row" style={{ gap: 6 }}>
                <Monitor size={14} color="var(--accent)" />
                <strong>Kali XFCE / X11 Auto-Resize & Custom Resolution Helper</strong>
              </div>
              <div style={{ color: "var(--text-secondary)", fontSize: 12 }}>
                GNOME (Ubuntu/Fedora) auto-resizes out of the box via DRM KMS. On{" "}
                <strong>Kali XFCE, Parrot, or Debian/Arch Xorg</strong>, XFCE&apos;s{" "}
                <span className="mono">xfsettingsd</span> often ignores EDID hotplug events — run
                this once inside the guest (or install <span className="mono">qemu-guest-agent</span>{" "}
                above) for instant automatic & custom resolution resizing:
              </div>
              <div className="log-terminal" style={{ maxHeight: 96, userSelect: "all", fontSize: 11 }}>
                {LINUX_XFCE_AUTORESIZE_SETUP_CMD}
              </div>
              <div>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    copyText(
                      "xfce-resize",
                      LINUX_XFCE_AUTORESIZE_SETUP_CMD,
                      "Copied Kali XFCE / X11 auto-resize udev helper."
                    )
                  }
                >
                  {copiedId === "xfce-resize" ? <Check size={12} /> : <Copy size={12} />}
                  {copiedId === "xfce-resize" ? "Copied!" : "Copy XFCE / X11 Auto-Resize Script"}
                </button>
              </div>
            </div>
          </div>
        )}

        {sharePort && (
          <div
            style={{
              padding: "13px 14px",
              borderRadius: "var(--radius-sm)",
              background: "var(--bg-input)",
              border: "1px solid var(--border-subtle)",
              fontSize: 12.5,
            }}
            className="stack"
          >
            <div className="row" style={{ gap: 6 }}>
              <Lock size={14} color="var(--emerald)" />
              <strong>Authenticated Host ↔ Guest Shared Folders (Per-VM Session)</strong>
            </div>
            <div style={{ color: "var(--text-secondary)" }}>
              Protected with a unique 128-bit per-VM session password and strict browser-origin
              isolation. Open inside this guest (NAT gateway <span className="mono">10.0.2.2</span>):
            </div>
            <div className="row-wrap" style={{ justifyContent: "space-between", gap: 8 }}>
              <span className="mono" style={{ color: "var(--accent)" }}>
                {shareTicket?.http_url ?? `http://10.0.2.2:${sharePort}/`}
              </span>
              <button
                className="btn btn-sm"
                onClick={() =>
                  copyText(
                    "share-url",
                    shareTicket?.http_url ?? `http://10.0.2.2:${sharePort}/`,
                    "Copied share URL."
                  )
                }
              >
                {copiedId === "share-url" ? <Check size={12} /> : <Copy size={12} />} Copy URL
              </button>
            </div>

            {shareTicket && (
              <>
                <div
                  className="row-wrap"
                  style={{
                    justifyContent: "space-between",
                    gap: 8,
                    padding: "8px 10px",
                    borderRadius: 6,
                    background: "var(--bg-surface)",
                    border: "1px solid var(--border-subtle)",
                  }}
                >
                  <div className="mono" style={{ fontSize: 12 }}>
                    User: <strong>{shareTicket.username}</strong> · Password:{" "}
                    <strong>
                      {showPassword ? shareTicket.password : "••••••••••••••••"}
                    </strong>
                  </div>
                  <div className="row" style={{ gap: 6 }}>
                    <button
                      type="button"
                      className="btn btn-sm btn-ghost"
                      onClick={() => setShowPassword((v) => !v)}
                      title={showPassword ? "Hide password" : "Reveal session password"}
                    >
                      {showPassword ? <EyeOff size={12} /> : <Eye size={12} />}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        copyText("share-pw", shareTicket.password, "Copied session password.")
                      }
                    >
                      {copiedId === "share-pw" ? <Check size={12} /> : <Copy size={12} />} Copy
                      Password
                    </button>
                  </div>
                </div>

                <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                  {isWindows ? (
                    <div className="row-wrap" style={{ justifyContent: "space-between", gap: 8 }}>
                      <span className="mono">
                        net use Z: http://10.0.2.2:{sharePort}\dropzone /user:
                        {shareTicket.username} &lt;password&gt;
                      </span>
                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        onClick={() =>
                          copyText(
                            "win-mount",
                            shareTicket.windows_mount_cmd,
                            "Copied authenticated Windows mount command."
                          )
                        }
                      >
                        {copiedId === "win-mount" ? <Check size={12} /> : <Copy size={12} />} Copy
                        Mount Cmd
                      </button>
                    </div>
                  ) : (
                    <span>
                      Linux Files Mount:{" "}
                      <span className="mono">{shareTicket.webdav_url}</span> (prompted for session
                      password)
                    </span>
                  )}
                </div>
              </>
            )}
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
