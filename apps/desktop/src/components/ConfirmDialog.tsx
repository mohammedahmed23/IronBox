import { useState } from "react";

interface DeleteVmModalProps {
  vmName: string;
  onConfirm: (confirmedName: string, deleteDisks: boolean) => Promise<void>;
  onCancel: () => void;
}

export function DeleteVmDialog({ vmName, onConfirm, onCancel }: DeleteVmModalProps) {
  const [typed, setTyped] = useState("");
  const [deleteDisks, setDeleteDisks] = useState(false);
  const [busy, setBusy] = useState(false);

  const matches = typed.trim() === vmName;

  async function handleSubmit() {
    if (!matches) return;
    setBusy(true);
    try {
      await onConfirm(typed.trim(), deleteDisks);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal-card stack">
        <h3 style={{ margin: 0, fontSize: 17 }}>Confirm Virtual Machine Deletion</h3>
        <p style={{ margin: 0, color: "var(--text-secondary)", fontSize: 13 }}>
          IronBox never deletes user VM data without explicit confirmation. Type{" "}
          <strong className="mono" style={{ color: "var(--text-primary)" }}>
            {vmName}
          </strong>{" "}
          below to remove this VM from the library.
        </p>

        <div className="field">
          <label>Confirm VM Name</label>
          <input
            className="input mono"
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            placeholder={vmName}
            autoFocus
          />
        </div>

        <label className="row" style={{ fontSize: 13, cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={deleteDisks}
            onChange={(e) => setDeleteDisks(e.target.checked)}
          />
          <span>
            Also permanently delete QCOW2 virtual disk & UEFI NVRAM files from disk (cannot be undone)
          </span>
        </label>

        <div className="row" style={{ justifyContent: "flex-end", marginTop: 6 }}>
          <button className="btn" onClick={onCancel} disabled={busy}>
            Cancel
          </button>
          <button
            className="btn btn-danger"
            disabled={!matches || busy}
            onClick={handleSubmit}
          >
            {busy ? "Deleting..." : deleteDisks ? "Delete VM & Disk Files" : "Remove VM Metadata Only"}
          </button>
        </div>
      </div>
    </div>
  );
}
