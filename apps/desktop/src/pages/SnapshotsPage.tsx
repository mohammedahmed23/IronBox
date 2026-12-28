import { useEffect, useState } from "react";
import { AlertTriangle, Camera, GitBranch, Info, List, RotateCcw, Trash2 } from "lucide-react";
import { api } from "../api/client";
import type { SnapshotCapabilityReport, SnapshotRecord, VmWithStatus } from "../api/types";
import { StatusBadge } from "../components/StatusBadge";
import { formatBytes, formatTimestamp } from "../utils/format";

interface SnapshotsPageProps {
  vms: VmWithStatus[];
  selectedVmId: string | null;
  onSelectVm: (id: string) => void;
  notify: (kind: "info" | "success" | "error", msg: string) => void;
}

export function SnapshotsPage({
  vms,
  selectedVmId,
  onSelectVm,
  notify,
}: SnapshotsPageProps) {
  const active = vms.find((v) => v.config.id === selectedVmId) ?? vms[0] ?? null;
  const [snapshots, setSnapshots] = useState<SnapshotRecord[]>([]);
  const [caps, setCaps] = useState<SnapshotCapabilityReport | null>(null);
  const [snapName, setSnapName] = useState("");
  const [snapDesc, setSnapDesc] = useState("");
  const [viewMode, setViewMode] = useState<"tree" | "table">("tree");
  const [busy, setBusy] = useState(false);

  async function reload(vmId: string) {
    try {
      const [c, list] = await Promise.all([
        api.getSnapshotCapabilities(vmId),
        api.listSnapshots(vmId),
      ]);
      setCaps(c);
      setSnapshots(list);
    } catch (e) {
      notify("error", String(e));
    }
  }

  useEffect(() => {
    if (active) {
      reload(active.config.id);
    }
  }, [active?.config.id, active?.runtime.state]);

  if (!active) {
    return (
      <div className="page-scroll">
        <div className="card" style={{ padding: 32, textAlign: "center", color: "var(--text-secondary)" }}>
          Create a VM to manage QCOW2 snapshots.
        </div>
      </div>
    );
  }

  const isRunning =
    active.runtime.state === "running" ||
    active.runtime.state === "paused" ||
    active.runtime.state === "starting" ||
    active.runtime.state === "stopping";
  const canCreateNow = isRunning
    ? Boolean(caps?.live_snapshots_supported)
    : Boolean(caps?.offline_snapshots_supported);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!active || !snapName.trim()) return;
    setBusy(true);
    try {
      await api.createSnapshot(active.config.id, snapName.trim(), snapDesc.trim());
      setSnapName("");
      setSnapDesc("");
      notify("success", `Snapshot '${snapName.trim()}' created.`);
      await reload(active.config.id);
    } catch (err) {
      notify("error", String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleRestore(name: string) {
    if (!active) return;
    setBusy(true);
    try {
      await api.restoreSnapshot(active.config.id, name);
      notify("success", `Restored VM disk to snapshot '${name}'.`);
      await reload(active.config.id);
    } catch (err) {
      notify("error", String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(name: string) {
    if (!active) return;
    setBusy(true);
    try {
      await api.deleteSnapshot(active.config.id, name);
      notify("info", `Deleted snapshot '${name}'.`);
      await reload(active.config.id);
    } catch (err) {
      notify("error", String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="page-scroll">
      <div className="page-container">
      <div className="page-header">
        <div>
          <h1 className="page-title">Snapshot Manager</h1>
          <p className="page-subtitle">
            Atomic QCOW2 restore points respecting QEMU disk & UEFI NVRAM constraints
          </p>
        </div>
        <div className="header-actions">
          <select
            className="select"
            style={{ width: 230 }}
            value={active.config.id}
            onChange={(e) => onSelectVm(e.target.value)}
          >
            {vms.map((v) => (
              <option key={v.config.id} value={v.config.id}>
                {v.config.name}
              </option>
            ))}
          </select>
          <StatusBadge state={active.runtime.state} />
        </div>
      </div>

      <div className="stack">
        {caps && caps.blocking_reasons.length > 0 && (
          <div className="banner banner-danger">
            <AlertTriangle size={16} />
            <div>{caps.blocking_reasons.join(" ")}</div>
          </div>
        )}
        {caps && caps.notes.length > 0 && (
          <div className="banner banner-info" style={{ alignItems: "center" }}>
            <Info size={16} style={{ flexShrink: 0 }} />
            <div style={{ flex: 1 }}>{caps.notes.join(" ")}</div>
            {caps.can_upgrade_nvram_to_qcow2 && (
              <button
                className="btn btn-sm btn-primary"
                disabled={busy || isRunning}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await api.convertVmNvramToQcow2(active.config.id);
                    notify(
                      "success",
                      "Upgraded UEFI NVRAM to efivars.qcow2 — live RAM+disk snapshots are now unlocked!"
                    );
                    await reload(active.config.id);
                  } catch (err) {
                    notify("error", String(err));
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                Convert UEFI NVRAM to QCOW2
              </button>
            )}
          </div>
        )}

        <div className="card">
          <h2 className="card-title" style={{ marginBottom: 12 }}>
            Take New Snapshot
          </h2>
          <form className="form-grid" onSubmit={handleCreate}>
            <div className="field">
              <label>Snapshot Identifier (ASCII letters, digits, `-`, `_`)</label>
              <input
                className="input mono"
                required
                placeholder="e.g., clean-install-v1"
                value={snapName}
                onChange={(e) => setSnapName(e.target.value)}
              />
            </div>
            <div className="field">
              <label>Description</label>
              <input
                className="input"
                placeholder="Before installing lab tools or malware samples"
                value={snapDesc}
                onChange={(e) => setSnapDesc(e.target.value)}
              />
            </div>
            <div className="field" style={{ justifyContent: "flex-end" }}>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={busy || !canCreateNow || !snapName.trim()}
              >
                <Camera size={14} /> {busy ? "Working..." : "Create Snapshot"}
              </button>
            </div>
          </form>
        </div>

        <div className="card" style={{ padding: 0 }}>
          <div
            className="row"
            style={{
              justifyContent: "space-between",
              padding: "14px 18px",
              borderBottom: "1px solid var(--border-subtle)",
            }}
          >
            <h2 className="card-title">Saved Snapshots ({snapshots.length})</h2>
            <div className="segmented">
              <button
                className={viewMode === "tree" ? "active" : ""}
                onClick={() => setViewMode("tree")}
              >
                <GitBranch size={13} /> Tree
              </button>
              <button
                className={viewMode === "table" ? "active" : ""}
                onClick={() => setViewMode("table")}
              >
                <List size={13} /> Table
              </button>
            </div>
          </div>
          {snapshots.length === 0 ? (
            <div style={{ padding: 28, textAlign: "center", color: "var(--text-secondary)" }}>
              No snapshots recorded for {active.config.name}.
            </div>
          ) : viewMode === "tree" ? (
            <div className="stack" style={{ padding: 18, gap: 10 }}>
              {(() => {
                // Build chronological root -> child lineage tree
                const chronological = [...snapshots].reverse();
                const byName = new Map(chronological.map((s) => [s.name, s]));
                const depthOf = (s: SnapshotRecord): number => {
                  let d = 0;
                  let cur = s.parent_name;
                  const seen = new Set<string>([s.name]);
                  while (cur && byName.has(cur) && !seen.has(cur) && d < 8) {
                    seen.add(cur);
                    d++;
                    cur = byName.get(cur)?.parent_name ?? null;
                  }
                  return d;
                };
                return chronological.map((s) => {
                  const depth = depthOf(s);
                  return (
                    <div
                      key={s.id}
                      style={{
                        marginLeft: depth * 26,
                        padding: "11px 14px",
                        borderRadius: "var(--radius-sm)",
                        background: "var(--bg-input)",
                        border: "1px solid var(--border-subtle)",
                        borderLeft: "3px solid var(--accent)",
                      }}
                      className="row-wrap"
                    >
                      <div style={{ flex: 1, minWidth: 200 }}>
                        <div className="row" style={{ gap: 8 }}>
                          <GitBranch size={14} color="var(--accent)" />
                          <span className="mono" style={{ fontWeight: 600 }}>
                            {s.name}
                          </span>
                          <span className={`badge ${s.is_live ? "badge-info" : "badge-stopped"}`}>
                            {s.is_live ? "Live RAM+Disk" : "Offline QCOW2"}
                          </span>
                          {s.parent_name && (
                            <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                              from <span className="mono">{s.parent_name}</span>
                            </span>
                          )}
                        </div>
                        <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 4 }}>
                          {s.description || "No description"} · {formatTimestamp(s.created_at)}
                        </div>
                      </div>
                      <div className="row" style={{ gap: 6 }}>
                        <button
                          className="btn btn-sm"
                          disabled={busy || (isRunning && !caps?.live_snapshots_supported)}
                          onClick={() => handleRestore(s.name)}
                        >
                          <RotateCcw size={13} /> Restore
                        </button>
                        <button
                          className="btn btn-sm btn-danger"
                          disabled={busy || (isRunning && !caps?.live_snapshots_supported)}
                          onClick={() => handleDelete(s.name)}
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </div>
                  );
                });
              })()}
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Snapshot Name</th>
                    <th>Description</th>
                    <th>Type</th>
                    <th>VM State</th>
                    <th>Created</th>
                    <th style={{ textAlign: "right" }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {snapshots.map((s) => (
                    <tr key={s.id}>
                      <td className="mono" style={{ fontWeight: 600 }}>
                        {s.name}
                      </td>
                      <td style={{ color: "var(--text-secondary)" }}>{s.description || "—"}</td>
                      <td>
                        <span className={`badge ${s.is_live ? "badge-info" : "badge-stopped"}`}>
                          {s.is_live ? "Live RAM+Disk" : "Offline QCOW2"}
                        </span>
                      </td>
                      <td className="mono">{formatBytes(s.vm_state_bytes)}</td>
                      <td style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                        {formatTimestamp(s.created_at)}
                      </td>
                      <td style={{ textAlign: "right" }}>
                        <div className="row" style={{ justifyContent: "flex-end" }}>
                          <button
                            className="btn btn-sm"
                            disabled={busy || (isRunning && !caps?.live_snapshots_supported)}
                            onClick={() => handleRestore(s.name)}
                          >
                            <RotateCcw size={13} /> Restore
                          </button>
                          <button
                            className="btn btn-sm btn-danger"
                            disabled={busy || (isRunning && !caps?.live_snapshots_supported)}
                            onClick={() => handleDelete(s.name)}
                          >
                            <Trash2 size={13} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
      </div>
    </div>
  );
}
