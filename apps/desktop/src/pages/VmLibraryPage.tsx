import { useState } from "react";
import {
  Camera,
  Copy,
  Disc,
  Download,
  Edit3,
  LayoutGrid,
  List,
  Monitor,
  Pause,
  Play,
  Plus,
  Power,
  RotateCw,
  Search,
  Sliders,
  Square,
  Trash2,
  Upload,
} from "lucide-react";
import type { ImportVmRequest, VmWithStatus } from "../api/types";
import { DeleteVmDialog } from "../components/ConfirmDialog";
import { ImportVmModal } from "../components/ImportVmModal";
import { OsAvatar } from "../components/OsAvatar";
import { StatusBadge } from "../components/StatusBadge";
import { formatBytes, formatRamMb, osProfileLabel } from "../utils/format";

interface VmLibraryPageProps {
  vms: VmWithStatus[];
  onCreateNew: () => void;
  onImportVm: (req: ImportVmRequest) => Promise<void>;
  onStartVm: (vmId: string) => Promise<void>;
  onPauseVm: (vmId: string) => Promise<void>;
  onResumeVm: (vmId: string) => Promise<void>;
  onGracefulShutdown: (vmId: string) => Promise<void>;
  onForceStop: (vmId: string) => Promise<void>;
  onRestartVm: (vmId: string) => Promise<void>;
  onRenameVm: (vmId: string, newName: string) => Promise<void>;
  onCloneVm: (vmId: string, cloneName: string, linked: boolean) => Promise<void>;
  onExportOva: (vmId: string, vmName: string) => Promise<void>;
  onDeleteVm: (vmId: string, confirmedName: string, deleteDisks: boolean) => Promise<void>;
  onOpenConsole: (vmId: string) => void;
  onOpenSettings: (vmId: string) => void;
  onOpenSnapshots: (vmId: string) => void;
}

export function VmLibraryPage({
  vms,
  onCreateNew,
  onImportVm,
  onStartVm,
  onPauseVm,
  onResumeVm,
  onGracefulShutdown,
  onForceStop,
  onRestartVm,
  onRenameVm,
  onCloneVm,
  onExportOva,
  onDeleteVm,
  onOpenConsole,
  onOpenSettings,
  onOpenSnapshots,
}: VmLibraryPageProps) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<"all" | "running" | "stopped">("all");
  const [viewMode, setViewMode] = useState<"cards" | "list">("cards");
  const [importOpen, setImportOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<VmWithStatus | null>(null);
  const [promptModal, setPromptModal] = useState<{
    mode: "rename" | "clone";
    vm: VmWithStatus;
    value: string;
    linked: boolean;
  } | null>(null);

  const filtered = vms.filter(({ config, runtime }) => {
    const matchesText =
      config.name.toLowerCase().includes(query.toLowerCase()) ||
      config.description.toLowerCase().includes(query.toLowerCase()) ||
      osProfileLabel(config.os_profile).toLowerCase().includes(query.toLowerCase());
    const matchesFilter =
      filter === "all" ||
      (filter === "running" && (runtime.state === "running" || runtime.state === "paused")) ||
      (filter === "stopped" && runtime.state === "stopped");
    return matchesText && matchesFilter;
  });

  return (
    <div className="page-scroll">
      <div className="page-container">
        <div className="page-header">
          <div>
            <h1 className="page-title">All Machines</h1>
            <p className="page-subtitle">
              Start, organize, clone, snapshot, and fine-tune your virtual machines
            </p>
          </div>
          <div className="header-actions">
            <div className="segmented" aria-label="View style">
              <button
                className={viewMode === "cards" ? "active" : ""}
                onClick={() => setViewMode("cards")}
                title="Card Grid"
              >
                <LayoutGrid size={14} /> Cards
              </button>
              <button
                className={viewMode === "list" ? "active" : ""}
                onClick={() => setViewMode("list")}
                title="Compact List"
              >
                <List size={14} /> List
              </button>
            </div>
            <button className="btn" onClick={() => setImportOpen(true)}>
              <Download size={15} /> Import VM
            </button>
            <button className="btn btn-primary" onClick={onCreateNew}>
              <Plus size={15} /> New Machine
            </button>
          </div>
        </div>

        <div className="row-wrap" style={{ justifyContent: "space-between", marginBottom: 18 }}>
          <div className="row" style={{ flex: 1, maxWidth: 380, position: "relative" }}>
            <Search
              size={15}
              color="var(--text-muted)"
              style={{ position: "absolute", left: 12, pointerEvents: "none" }}
            />
            <input
              className="input"
              style={{ paddingLeft: 36 }}
              placeholder="Search machines by name, OS, or note..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="segmented">
            {(["all", "running", "stopped"] as const).map((tab) => (
              <button
                key={tab}
                className={filter === tab ? "active" : ""}
                onClick={() => setFilter(tab)}
              >
                {tab === "all" ? "All" : tab === "running" ? "Running" : "Powered Off"}
              </button>
            ))}
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="card" style={{ textAlign: "center", padding: "48px 24px" }}>
            <h3 style={{ margin: "0 0 8px", fontSize: 17 }}>
              {vms.length === 0 ? "No virtual machines yet" : "No machines match your filter"}
            </h3>
            <p style={{ margin: "0 0 18px", color: "var(--text-secondary)", fontSize: 13.5 }}>
              {vms.length === 0
                ? "Create your first Linux or Windows VM from a standard ISO image."
                : "Try clearing the search box or switching status filters."}
            </p>
            <div className="row" style={{ justifyContent: "center", gap: 10 }}>
              <button className="btn" onClick={() => setImportOpen(true)}>
                <Download size={15} /> Import VirtualBox / Disk
              </button>
              <button className="btn btn-primary" onClick={onCreateNew}>
                <Plus size={15} /> Create Virtual Machine
              </button>
            </div>
          </div>
        ) : viewMode === "cards" ? (
          <div className="vm-card-grid">
            {filtered.map((item) => {
              const { config, runtime } = item;
              const isRunning = runtime.state === "running" || runtime.state === "paused";
              const isTransitioning =
                runtime.state === "starting" || runtime.state === "stopping";
              const isPaused = runtime.state === "paused";
              const primaryDisk = config.disks[0];
              const isLinkedClone = Boolean(primaryDisk?.backing_file);
              const needsIso =
                !isRunning &&
                !isLinkedClone &&
                !config.iso_path &&
                runtime.actual_disk_bytes < 5 * 1024 * 1024;
              return (
                <div key={config.id} className="card-interactive stack" style={{ gap: 14 }}>
                  <div
                    className="row"
                    style={{ justifyContent: "space-between", alignItems: "flex-start" }}
                  >
                    <div className="row" style={{ gap: 12, minWidth: 0 }}>
                      <OsAvatar os={config.os_profile} />
                      <div style={{ minWidth: 0 }}>
                        <div
                          style={{
                            fontWeight: 600,
                            fontSize: 15.5,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {config.name}
                        </div>
                        <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                          {osProfileLabel(config.os_profile)}
                          {config.iso_path ? " · ISO Attached" : ""}
                        </div>
                      </div>
                    </div>
                    <StatusBadge state={runtime.state} />
                  </div>

                  {config.description && (
                    <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                      {config.description}
                    </div>
                  )}

                  <div
                    className="row-wrap"
                    style={{
                      padding: "10px 12px",
                      borderRadius: "var(--radius-sm)",
                      background: "var(--bg-input)",
                      border: "1px solid var(--border-subtle)",
                      fontSize: 12.5,
                      color: "var(--text-secondary)",
                      justifyContent: "space-between",
                    }}
                  >
                    <span>
                      <strong style={{ color: "var(--text-primary)" }}>{config.vcpus}</strong> CPU ·{" "}
                      <strong style={{ color: "var(--text-primary)" }}>
                        {formatRamMb(config.ram_mb)}
                      </strong>
                      {isRunning && (
                        <span className="mono" style={{ marginLeft: 8, color: "var(--accent)", fontSize: 11.5 }}>
                          ({runtime.host_cpu_percent.toFixed(0)}% · {runtime.host_ram_mb} MiB)
                        </span>
                      )}
                    </span>
                    <span className="mono" style={{ fontSize: 11.5 }}>
                      {formatBytes(runtime.actual_disk_bytes)} /{" "}
                      {primaryDisk ? `${primaryDisk.size_gb} GiB` : "—"}
                    </span>
                  </div>

                  <div className="row-wrap" style={{ gap: 6 }}>
                    {isRunning && runtime.guest_ips.length > 0 && (
                      <span className="badge badge-info mono" title="Live Guest IP address">
                        IP {runtime.guest_ips[0]}
                      </span>
                    )}
                    {isLinkedClone && (
                      <span className="badge badge-info" title="QCOW2 Linked Clone backing chain">
                        Linked Clone
                      </span>
                    )}
                    {needsIso && (
                      <span
                        className="badge badge-warn"
                        title="This virtual disk is blank — attach a downloaded OS ISO before booting"
                      >
                        <Disc size={11} /> Needs OS ISO
                      </span>
                    )}
                    <span className="badge badge-stopped">
                      {config.firmware === "bios"
                        ? "BIOS"
                        : config.firmware === "uefi_secure_boot"
                        ? "UEFI Secure Boot"
                        : "UEFI"}
                    </span>
                    {config.tpm.enabled && <span className="badge badge-info">vTPM 2.0</span>}
                    {config.nics.map((n) => (
                      <span key={n.id} className="badge badge-stopped">
                        {n.mode === "nat"
                          ? "Internet (NAT)"
                          : n.mode === "isolated"
                          ? "Air-Gapped Lab"
                          : n.mode === "bridged"
                          ? "Bridged"
                          : "Offline"}
                      </span>
                    ))}
                  </div>

                  <div
                    className="row"
                    style={{
                      justifyContent: "space-between",
                      borderTop: "1px solid var(--border-subtle)",
                      paddingTop: 12,
                    }}
                  >
                    {isRunning ? (
                      <div className="row" style={{ gap: 6, flex: 1 }}>
                        <button
                          className="btn btn-sm btn-primary"
                          style={{ flex: 1 }}
                          onClick={() => onOpenConsole(config.id)}
                        >
                          <Monitor size={14} /> Open Display
                        </button>
                        <button
                          className="btn btn-sm btn-icon"
                          onClick={() => (isPaused ? onResumeVm(config.id) : onPauseVm(config.id))}
                          title={isPaused ? "Resume machine" : "Pause / freeze machine"}
                        >
                          {isPaused ? <Play size={14} /> : <Pause size={14} />}
                        </button>
                        <button
                          className="btn btn-sm btn-icon"
                          onClick={() => onRestartVm(config.id)}
                          title="Restart machine"
                        >
                          <RotateCw size={14} />
                        </button>
                        <button
                          className="btn btn-sm btn-icon"
                          onClick={() => onGracefulShutdown(config.id)}
                          title="Shut down gracefully"
                        >
                          <Power size={14} />
                        </button>
                        <button
                          className="btn btn-sm btn-icon btn-danger"
                          onClick={() => onForceStop(config.id)}
                          title="Force power off"
                        >
                          <Square size={14} />
                        </button>
                      </div>
                    ) : isTransitioning ? (
                      <div className="row" style={{ gap: 6, flex: 1, justifyContent: "space-between" }}>
                        <span style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                          {runtime.state === "starting" ? "Starting machine..." : "Stopping machine..."}
                        </span>
                        <button
                          className="btn btn-sm btn-icon btn-danger"
                          onClick={() => onForceStop(config.id)}
                          title="Force power off"
                        >
                          <Square size={14} />
                        </button>
                      </div>
                    ) : (
                      <>
                        <button
                          className="btn btn-sm btn-success"
                          onClick={() => onStartVm(config.id)}
                        >
                          <Play size={14} /> Start
                        </button>
                        <div className="row" style={{ gap: 4 }}>
                          <button
                            className="btn btn-sm btn-ghost btn-icon"
                            onClick={() => onOpenSettings(config.id)}
                            title="Settings"
                          >
                            <Sliders size={14} />
                          </button>
                          <button
                            className="btn btn-sm btn-ghost btn-icon"
                            onClick={() => onOpenSnapshots(config.id)}
                            title="Snapshots"
                          >
                            <Camera size={14} />
                          </button>
                          <button
                            className="btn btn-sm btn-ghost btn-icon"
                            onClick={() =>
                              setPromptModal({
                                mode: "rename",
                                vm: item,
                                value: config.name,
                                linked: false,
                              })
                            }
                            title="Rename"
                          >
                            <Edit3 size={14} />
                          </button>
                          <button
                            className="btn btn-sm btn-ghost btn-icon"
                            onClick={() =>
                              setPromptModal({
                                mode: "clone",
                                vm: item,
                                value: `${config.name} Copy`,
                                linked: false,
                              })
                            }
                            title="Duplicate / Linked Clone"
                          >
                            <Copy size={14} />
                          </button>
                          <button
                            className="btn btn-sm btn-ghost btn-icon"
                            onClick={() => onExportOva(config.id, config.name)}
                            title="Export to portable .ova appliance"
                          >
                            <Upload size={14} />
                          </button>
                          <button
                            className="btn btn-sm btn-ghost btn-icon"
                            style={{ color: "var(--rose)" }}
                            onClick={() => setDeleteTarget(item)}
                            title="Delete"
                          >
                            <Trash2 size={14} />
                          </button>
                        </div>
                      </>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="card" style={{ padding: 0 }}>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Machine</th>
                    <th>Status</th>
                    <th>Resources</th>
                    <th>Storage</th>
                    <th style={{ textAlign: "right" }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((item) => {
                    const { config, runtime } = item;
                    const isRunning =
                      runtime.state === "running" || runtime.state === "paused";
                    const isTransitioning =
                      runtime.state === "starting" || runtime.state === "stopping";
                    const isPaused = runtime.state === "paused";
                    const primaryDisk = config.disks[0];
                    return (
                      <tr key={config.id}>
                        <td>
                          <div className="row" style={{ gap: 10 }}>
                            <OsAvatar os={config.os_profile} size="sm" />
                            <div>
                              <div style={{ fontWeight: 600 }}>{config.name}</div>
                              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                                {osProfileLabel(config.os_profile)}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td>
                          <StatusBadge state={runtime.state} />
                        </td>
                        <td className="mono" style={{ fontSize: 12.5 }}>
                          {config.vcpus} CPU · {formatRamMb(config.ram_mb)}
                        </td>
                        <td className="mono" style={{ fontSize: 12.5 }}>
                          {formatBytes(runtime.actual_disk_bytes)} /{" "}
                          {primaryDisk ? `${primaryDisk.size_gb} GiB` : "—"}
                        </td>
                        <td>
                          <div className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                            {isRunning ? (
                              <>
                                <button
                                  className="btn btn-sm btn-primary"
                                  onClick={() => onOpenConsole(config.id)}
                                >
                                  <Monitor size={13} /> Display
                                </button>
                                <button
                                  className="btn btn-sm"
                                  onClick={() =>
                                    isPaused ? onResumeVm(config.id) : onPauseVm(config.id)
                                  }
                                  title={isPaused ? "Resume" : "Pause"}
                                >
                                  {isPaused ? <Play size={13} /> : <Pause size={13} />}
                                </button>
                                <button
                                  className="btn btn-sm"
                                  onClick={() => onGracefulShutdown(config.id)}
                                  title="Graceful shutdown"
                                >
                                  <Power size={13} />
                                </button>
                                <button
                                  className="btn btn-sm btn-danger"
                                  onClick={() => onForceStop(config.id)}
                                  title="Force power off"
                                >
                                  <Square size={13} />
                                </button>
                              </>
                            ) : isTransitioning ? (
                              <button
                                className="btn btn-sm btn-danger"
                                onClick={() => onForceStop(config.id)}
                                title="Force power off"
                              >
                                <Square size={13} /> Stop
                              </button>
                            ) : (
                              <>
                                <button
                                  className="btn btn-sm btn-success"
                                  onClick={() => onStartVm(config.id)}
                                >
                                  <Play size={13} /> Start
                                </button>
                                <button
                                  className="btn btn-sm btn-ghost"
                                  onClick={() => onOpenSettings(config.id)}
                                >
                                  <Sliders size={13} />
                                </button>
                                <button
                                  className="btn btn-sm btn-ghost"
                                  onClick={() => onOpenSnapshots(config.id)}
                                >
                                  <Camera size={13} />
                                </button>
                                <button
                                  className="btn btn-sm btn-ghost"
                                  style={{ color: "var(--rose)" }}
                                  onClick={() => setDeleteTarget(item)}
                                >
                                  <Trash2 size={13} />
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {importOpen && (
          <ImportVmModal
            onClose={() => setImportOpen(false)}
            onImport={onImportVm}
          />
        )}

        {deleteTarget && (
          <DeleteVmDialog
            vmName={deleteTarget.config.name}
            onCancel={() => setDeleteTarget(null)}
            onConfirm={async (confirmedName, deleteDisks) => {
              await onDeleteVm(deleteTarget.config.id, confirmedName, deleteDisks);
              setDeleteTarget(null);
            }}
          />
        )}

        {promptModal && (
          <div className="modal-backdrop">
            <div className="modal-card stack">
              <h3 style={{ margin: 0, fontSize: 17 }}>
                {promptModal.mode === "rename" ? "Rename Machine" : "Duplicate Machine"}
              </h3>
              <p style={{ margin: 0, color: "var(--text-secondary)", fontSize: 13 }}>
                {promptModal.mode === "clone"
                  ? "Creates a fresh independent copy of this machine's disk with new network MAC addresses."
                  : `Give "${promptModal.vm.config.name}" a new name.`}
              </p>
              <input
                className="input"
                value={promptModal.value}
                onChange={(e) => setPromptModal({ ...promptModal, value: e.target.value })}
                autoFocus
              />
              {promptModal.mode === "clone" && (
                <label className="row" style={{ gap: 8, fontSize: 13, cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={promptModal.linked}
                    onChange={(e) => setPromptModal({ ...promptModal, linked: e.target.checked })}
                  />
                  <span>
                    <strong>Linked Clone</strong> (instant, uses QCOW2 backing file & kilobytes of
                    disk space)
                  </span>
                </label>
              )}
              <div className="row" style={{ justifyContent: "flex-end" }}>
                <button className="btn btn-ghost" onClick={() => setPromptModal(null)}>
                  Cancel
                </button>
                <button
                  className="btn btn-primary"
                  disabled={!promptModal.value.trim()}
                  onClick={async () => {
                    const target = promptModal;
                    setPromptModal(null);
                    if (target.mode === "rename") {
                      await onRenameVm(target.vm.config.id, target.value.trim());
                    } else {
                      await onCloneVm(target.vm.config.id, target.value.trim(), target.linked);
                    }
                  }}
                >
                  {promptModal.mode === "rename"
                    ? "Save Name"
                    : promptModal.linked
                    ? "Create Linked Clone"
                    : "Create Full Copy"}
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
