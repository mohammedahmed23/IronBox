export interface ToastItem {
  id: number;
  kind: "info" | "success" | "error";
  message: string;
}

export function ToastStack({
  toasts,
  onDismiss,
}: {
  toasts: ToastItem[];
  onDismiss: (id: number) => void;
}) {
  if (toasts.length === 0) return null;
  return (
    <div className="toast-stack" role="status" aria-live="polite">
      {toasts.map((t) => (
        <div
          key={t.id}
          className={`toast ${t.kind}`}
          onClick={() => onDismiss(t.id)}
          style={{ cursor: "pointer" }}
        >
          {t.message}
        </div>
      ))}
    </div>
  );
}
