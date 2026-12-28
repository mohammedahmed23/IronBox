import { useEffect, useState } from "react";
import { FolderOpen, Monitor, Moon, Save, Sun } from "lucide-react";
import { api } from "../api/client";
import type { AccelerationPolicy, AppPreferences, DisplayScalingMode } from "../api/types";
import type { ThemeMode } from "../utils/theme";

interface PreferencesPageProps {
  themeMode: ThemeMode;
  onChangeTheme: (mode: ThemeMode) => void;
  onOpenSetupAssistant: () => void;
  onSaved: () => Promise<void>;
  notify: (kind: "info" | "success" | "error", msg: string) => void;
}

export function PreferencesPage({
  themeMode,
  onChangeTheme,
  onOpenSetupAssistant,
  onSaved,
  notify,
}: PreferencesPageProps) {
  const [prefs, setPrefs] = useState<AppPreferences | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    api
      .getPreferences()
      .then(setPrefs)
      .catch((e) => notify("error", String(e)));
  }, []);

  if (!prefs) {
    return (
      <div className="page-scroll">
        <div className="card">Loading preferences...</div>
      </div>
    );
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    if (!prefs) return;
    setSaving(true);
    try {
      const saved = await api.savePreferences(prefs);
      setPrefs(saved);
      await onSaved();
      notify("success", "Application preferences saved and diagnostics refreshed.");
    } catch (err) {
      notify("error", String(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="page-scroll">
      <div className="page-container" style={{ maxWidth: 960 }}>
      <div className="page-header">
        <div>
          <h1 className="page-title">Application Preferences</h1>
          <p className="page-subtitle">
            Configure QEMU engine binaries, EDK2/OVMF firmware location, VM storage root, and defaults
          </p>
        </div>
        <button type="button" className="btn" onClick={onOpenSetupAssistant}>
          Run Setup Assistant
        </button>
      </div>

      <form className="stack" onSubmit={handleSave}>
        <div className="card">
          <div className="card-header" style={{ marginBottom: 8 }}>
            <div>
              <h2 className="card-title">Appearance & Theme</h2>
              <p className="card-desc">
                Choose Light, Dark, or follow your Windows 11 system theme automatically
              </p>
            </div>
            <div className="segmented">
              <button
                type="button"
                className={themeMode === "light" ? "active" : ""}
                onClick={() => onChangeTheme("light")}
              >
                <Sun size={14} /> Light
              </button>
              <button
                type="button"
                className={themeMode === "dark" ? "active" : ""}
                onClick={() => onChangeTheme("dark")}
              >
                <Moon size={14} /> Dark
              </button>
              <button
                type="button"
                className={themeMode === "system" ? "active" : ""}
                onClick={() => onChangeTheme("system")}
              >
                <Monitor size={14} /> System
              </button>
            </div>
          </div>
        </div>

        <div className="card">
          <h2 className="card-title" style={{ marginBottom: 14 }}>
            Virtualization Binaries & Firmware Paths
          </h2>
          <div className="stack">
            <div className="field">
              <label>VM Storage Directory (QCOW2 disks & per-VM NVRAM)</label>
              <div className="row">
                <input
                  className="input mono"
                  value={prefs.vm_storage_dir}
                  onChange={(e) => setPrefs({ ...prefs, vm_storage_dir: e.target.value })}
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={async () => {
                    const d = await api.pickDirectory("Select VM Storage Directory");
                    if (d) setPrefs({ ...prefs, vm_storage_dir: d });
                  }}
                >
                  <FolderOpen size={13} /> Browse
                </button>
              </div>
            </div>

            <div className="field">
              <label>qemu-system-x86_64 Path (Leave blank for automatic discovery)</label>
              <div className="row">
                <input
                  className="input mono"
                  placeholder="Auto-detect (e.g., C:\Program Files\qemu\qemu-system-x86_64.exe)"
                  value={prefs.qemu_binary_path ?? ""}
                  onChange={(e) =>
                    setPrefs({ ...prefs, qemu_binary_path: e.target.value.trim() || null })
                  }
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={async () => {
                    const f = await api.pickExecutableFile("Select qemu-system-x86_64.exe");
                    if (f) setPrefs({ ...prefs, qemu_binary_path: f });
                  }}
                >
                  <FolderOpen size={13} /> Browse
                </button>
              </div>
            </div>

            <div className="field">
              <label>qemu-img Path (Leave blank for automatic discovery)</label>
              <div className="row">
                <input
                  className="input mono"
                  placeholder="Auto-detect (e.g., C:\Program Files\qemu\qemu-img.exe)"
                  value={prefs.qemu_img_path ?? ""}
                  onChange={(e) =>
                    setPrefs({ ...prefs, qemu_img_path: e.target.value.trim() || null })
                  }
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={async () => {
                    const f = await api.pickExecutableFile("Select qemu-img.exe");
                    if (f) setPrefs({ ...prefs, qemu_img_path: f });
                  }}
                >
                  <FolderOpen size={13} /> Browse
                </button>
              </div>
            </div>

            <div className="field">
              <label>EDK2 / OVMF UEFI Firmware Directory</label>
              <div className="row">
                <input
                  className="input mono"
                  placeholder="Auto-detect (e.g., C:\Program Files\qemu\share)"
                  value={prefs.firmware_dir ?? ""}
                  onChange={(e) =>
                    setPrefs({ ...prefs, firmware_dir: e.target.value.trim() || null })
                  }
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={async () => {
                    const d = await api.pickDirectory("Select EDK2/OVMF Firmware Directory");
                    if (d) setPrefs({ ...prefs, firmware_dir: d });
                  }}
                >
                  <FolderOpen size={13} /> Browse
                </button>
              </div>
            </div>

            <div className="field">
              <label>swtpm Binary Path (Optional — Windows 11 vTPM 2.0)</label>
              <input
                className="input mono"
                placeholder="Auto-detect (e.g., C:\msys64\ucrt64\bin\swtpm.exe)"
                value={prefs.swtpm_path ?? ""}
                onChange={(e) => setPrefs({ ...prefs, swtpm_path: e.target.value.trim() || null })}
              />
            </div>
          </div>
        </div>

        <div className="card">
          <h2 className="card-title" style={{ marginBottom: 14 }}>
            Display & Safety Defaults
          </h2>
          <div className="form-grid">
            <div className="field">
              <label>Default Display Scaling</label>
              <select
                className="select"
                value={prefs.default_display_scaling}
                onChange={(e) =>
                  setPrefs({
                    ...prefs,
                    default_display_scaling: e.target.value as DisplayScalingMode,
                  })
                }
              >
                <option value="auto_resize_guest">Auto-Resize Guest</option>
                <option value="native_one_to_one">Native 1:1</option>
                <option value="fit_aspect">Fit Aspect</option>
              </select>
            </div>
            <div className="field">
              <label>Default Input Release Shortcut</label>
              <select
                className="select"
                value={prefs.input_release_shortcut}
                onChange={(e) => setPrefs({ ...prefs, input_release_shortcut: e.target.value })}
              >
                <option value="Ctrl+Alt+G">Ctrl+Alt+G</option>
                <option value="RightCtrl">RightCtrl</option>
                <option value="RightAlt">RightAlt</option>
              </select>
            </div>
            <div className="field">
              <label>Default Acceleration Policy</label>
              <select
                className="select"
                value={prefs.default_acceleration}
                onChange={(e) =>
                  setPrefs({
                    ...prefs,
                    default_acceleration: e.target.value as AccelerationPolicy,
                  })
                }
              >
                <option value="hardware_required">Hardware Required (WHPX / KVM)</option>
                <option value="allow_software_fallback">Allow Software TCG Fallback</option>
              </select>
            </div>
          </div>
        </div>

        <div className="row" style={{ justifyContent: "flex-end" }}>
          <button type="submit" className="btn btn-primary" disabled={saving}>
            <Save size={14} /> {saving ? "Saving..." : "Save Preferences"}
          </button>
        </div>
      </form>
      </div>
    </div>
  );
}
