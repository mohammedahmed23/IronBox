import { useEffect, useState } from "react";
import { Boxes, Camera, Play, Plus, RotateCcw, Square, Trash2 } from "lucide-react";
import { api } from "../api/client";
import type { LabGroup, VirtualNetwork, VmWithStatus } from "../api/types";
import { OsAvatar } from "../components/OsAvatar";
import { StatusBadge } from "../components/StatusBadge";

interface LabsPageProps {
  vms: VmWithStatus[];
  networks: VirtualNetwork[];
  onRefreshVms: () => Promise<void>;
  notify: (kind: "info" | "success" | "error", msg: string) => void;
}

export function LabsPage({ vms, networks, onRefreshVms, notify }: LabsPageProps) {
  const [labs, setLabs] = useState<LabGroup[]>([]);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [networkId, setNetworkId] = useState<string>("net-cyber-lab");
  const [selectedVmIds, setSelectedVmIds] = useState<string[]>([]);
  const [busyLabId, setBusyLabId] = useState<string | null>(null);
  const [snapModal, setSnapModal] = useState<{
    lab: LabGroup;
    mode: "snapshot" | "restore";
    snapName: string;
  } | null>(null);

  async function reloadLabs() {
    try {
      setLabs(await api.listLabs());
    } catch {
      // ignore outside Tauri
    }
  }

  useEffect(() => {
    reloadLabs();
  }, []);

  function toggleVm(id: string) {
    setSelectedVmIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  }

  async function handleCreateLab(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || selectedVmIds.length === 0) return;
    try {
      await api.createLab({
        name: name.trim(),
        description: description.trim(),
        network_id: networkId || null,
        vm_ids: selectedVmIds,
      });
      setName("");
      setDescription("");
      setSelectedVmIds([]);
      notify("success", "Cyber Lab created.");
      await reloadLabs();
    } catch (err) {
      notify("error", String(err));
    }
  }

  async function runLabAction(labId: string, fn: () => Promise<string[]>, label: string) {
    setBusyLabId(labId);
    try {
      const results = await fn();
      notify("success", `${label}: ${results.join(" · ")}`);
      await onRefreshVms();
    } catch (err) {
      notify("error", String(err));
    } finally {
      setBusyLabId(null);
    }
  }

  return (
    <div className="page-scroll">
      <div className="page-container">
        <div className="page-header">
          <div>
            <h1 className="page-title">Cyber Labs</h1>
            <p className="page-subtitle">
              Group multi-VM topologies and orchestrate 1-click Start, Stop, Snapshot, and Revert
            </p>
          </div>
        </div>

        <div className="stack">
          {labs.length === 0 ? (
            <div className="card" style={{ textAlign: "center", padding: "36px 24px" }}>
              <Boxes size={28} color="var(--accent)" style={{ marginBottom: 10 }} />
              <h3 style={{ margin: "0 0 6px" }}>No Cyber Labs Configured Yet</h3>
              <p style={{ margin: 0, color: "var(--text-secondary)", fontSize: 13.5 }}>
                Combine an attacker VM (e.g., Kali) with one or more target VMs below to launch,
                snapshot, and reset entire lab environments together.
              </p>
            </div>
          ) : (
            <div className="vm-card-grid">
              {labs.map((lab) => {
                const members = lab.vm_ids
                  .map((id) => vms.find((v) => v.config.id === id))
                  .filter((v): v is VmWithStatus => Boolean(v));
                const activeCount = members.filter(
                  (m) => m.runtime.state === "running" || m.runtime.state === "paused"
                ).length;
                const netName =
                  networks.find((n) => n.id === lab.network_id)?.name ?? "Mixed Networks";
                const busy = busyLabId === lab.id;

                return (
                  <div key={lab.id} className="card stack" style={{ gap: 14 }}>
                    <div className="row" style={{ justifyContent: "space-between" }}>
                      <div>
                        <h3 style={{ margin: 0, fontSize: 16 }}>{lab.name}</h3>
                        <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                          {lab.description || netName}
                        </div>
                      </div>
                      <span
                        className={`badge ${activeCount > 0 ? "badge-running" : "badge-stopped"}`}
                      >
                        {activeCount}/{members.length} Active
                      </span>
                    </div>

                    <div className="stack" style={{ gap: 6 }}>
                      {members.map((m) => (
                        <div
                          key={m.config.id}
                          className="row"
                          style={{
                            justifyContent: "space-between",
                            padding: "7px 10px",
                            borderRadius: "var(--radius-sm)",
                            background: "var(--bg-input)",
                            border: "1px solid var(--border-subtle)",
                          }}
                        >
                          <div className="row" style={{ gap: 8 }}>
                            <OsAvatar os={m.config.os_profile} size="sm" />
                            <div>
                              <div style={{ fontSize: 13, fontWeight: 500 }}>{m.config.name}</div>
                              {m.runtime.guest_ips.length > 0 && (
                                <div className="mono" style={{ fontSize: 11, color: "var(--accent)" }}>
                                  {m.runtime.guest_ips.join(", ")}
                                </div>
                              )}
                            </div>
                          </div>
                          <StatusBadge state={m.runtime.state} />
                        </div>
                      ))}
                    </div>

                    <div
                      className="row-wrap"
                      style={{
                        justifyContent: "space-between",
                        borderTop: "1px solid var(--border-subtle)",
                        paddingTop: 12,
                      }}
                    >
                      <div className="row-wrap" style={{ gap: 6 }}>
                        <button
                          className="btn btn-sm btn-success"
                          disabled={busy}
                          onClick={() =>
                            runLabAction(lab.id, () => api.startLab(lab.id), "Started lab")
                          }
                        >
                          <Play size={13} /> Start All
                        </button>
                        <button
                          className="btn btn-sm btn-danger"
                          disabled={busy || activeCount === 0}
                          onClick={() =>
                            runLabAction(lab.id, () => api.stopLab(lab.id), "Stopped lab")
                          }
                        >
                          <Square size={13} /> Stop All
                        </button>
                        <button
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={() =>
                            setSnapModal({ lab, mode: "snapshot", snapName: "lab-clean" })
                          }
                        >
                          <Camera size={13} /> Snapshot
                        </button>
                        <button
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={() =>
                            setSnapModal({ lab, mode: "restore", snapName: "lab-clean" })
                          }
                        >
                          <RotateCcw size={13} /> Revert
                        </button>
                      </div>
                      <button
                        className="btn btn-sm btn-ghost btn-icon"
                        style={{ color: "var(--rose)" }}
                        disabled={busy}
                        onClick={async () => {
                          await api.deleteLab(lab.id);
                          notify("info", `Deleted lab '${lab.name}'.`);
                          await reloadLabs();
                        }}
                        title="Delete lab group (keeps VMs)"
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          <div className="card">
            <h2 className="card-title" style={{ marginBottom: 14 }}>
              Create New Cyber Lab
            </h2>
            <form className="stack" onSubmit={handleCreateLab}>
              <div className="form-grid">
                <div className="field">
                  <label>Lab Name</label>
                  <input
                    className="input"
                    required
                    placeholder="e.g., Active Directory Pentest Lab"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label>Primary Lab Network</label>
                  <select
                    className="select"
                    value={networkId}
                    onChange={(e) => setNetworkId(e.target.value)}
                  >
                    {networks.map((n) => (
                      <option key={n.id} value={n.id}>
                        {n.name} ({n.cidr})
                      </option>
                    ))}
                  </select>
                </div>
                <div className="field">
                  <label>Description</label>
                  <input
                    className="input"
                    placeholder="Scenario notes & objectives"
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                  />
                </div>
              </div>

              <div className="field">
                <label>Select Member Virtual Machines ({selectedVmIds.length} selected)</label>
                {vms.length === 0 ? (
                  <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                    Create or import VMs first before grouping them into a lab.
                  </div>
                ) : (
                  <div className="row-wrap" style={{ gap: 8 }}>
                    {vms.map((vm) => {
                      const active = selectedVmIds.includes(vm.config.id);
                      return (
                        <button
                          key={vm.config.id}
                          type="button"
                          className={`btn btn-sm ${active ? "btn-primary" : ""}`}
                          onClick={() => toggleVm(vm.config.id)}
                        >
                          {vm.config.name}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              <div>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={!name.trim() || selectedVmIds.length === 0}
                >
                  <Plus size={14} /> Create Lab Group
                </button>
              </div>
            </form>
          </div>
        </div>

        {snapModal && (
          <div className="modal-backdrop">
            <div className="modal-card stack">
              <h3 style={{ margin: 0 }}>
                {snapModal.mode === "snapshot"
                  ? `Snapshot All VMs in "${snapModal.lab.name}"`
                  : `Revert All VMs in "${snapModal.lab.name}"`}
              </h3>
              <p style={{ margin: 0, fontSize: 13, color: "var(--text-secondary)" }}>
                {snapModal.mode === "snapshot"
                  ? "Creates a matching offline QCOW2 snapshot tag across every stopped VM in this lab."
                  : "Stops any running VMs in this lab and reverts every member VM to the matching snapshot tag."}
              </p>
              <input
                className="input mono"
                value={snapModal.snapName}
                onChange={(e) => setSnapModal({ ...snapModal, snapName: e.target.value })}
                placeholder="lab-clean"
                autoFocus
              />
              <div className="row" style={{ justifyContent: "flex-end" }}>
                <button className="btn btn-ghost" onClick={() => setSnapModal(null)}>
                  Cancel
                </button>
                <button
                  className="btn btn-primary"
                  disabled={!snapModal.snapName.trim()}
                  onClick={async () => {
                    const target = snapModal;
                    setSnapModal(null);
                    if (target.mode === "snapshot") {
                      await runLabAction(
                        target.lab.id,
                        () =>
                          api.snapshotLab(
                            target.lab.id,
                            target.snapName.trim(),
                            `Lab snapshot for ${target.lab.name}`
                          ),
                        "Lab snapshot"
                      );
                    } else {
                      await runLabAction(
                        target.lab.id,
                        () => api.restoreLabSnapshot(target.lab.id, target.snapName.trim()),
                        "Lab reverted"
                      );
                    }
                  }}
                >
                  {snapModal.mode === "snapshot" ? "Create Lab Snapshot" : "Revert Lab Now"}
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
