import { useState, useEffect, useRef } from "react";
import { AlertTriangle, X } from "lucide-react";

interface ConfirmModalProps {
  open: boolean;
  title: string;
  description: string;
  requiredPhrase: string;
  confirmLabel: string;
  cancelLabel: string;
  typeHint: string;
  closeLabel: string;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmModal({
  open,
  title,
  description,
  requiredPhrase,
  confirmLabel,
  cancelLabel,
  typeHint,
  closeLabel,
  danger = true,
  onConfirm,
  onCancel,
}: ConfirmModalProps) {
  const [typed, setTyped] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setTyped("");
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCancel();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onCancel]);

  if (!open) return null;
  const matched = typed.trim() === requiredPhrase;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ backgroundColor: "rgba(18, 19, 25, 0.56)", backdropFilter: "blur(4px)" }}
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-modal-title"
    >
      <div className="surface-card enter-card w-full max-w-lg p-6">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <div
              className="flex h-10 w-10 items-center justify-center rounded-full"
              style={{
                backgroundColor: danger ? "var(--danger-bg)" : "var(--muted)",
                color: danger ? "var(--danger)" : "var(--lavender-active)",
              }}
            >
              <AlertTriangle size={18} aria-hidden="true" />
            </div>
            <h2 id="confirm-modal-title" className="text-lg font-bold m-0">
              {title}
            </h2>
          </div>
          <button
            type="button"
            className="btn-secondary !p-2"
            onClick={onCancel}
            aria-label={closeLabel}
          >
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <p className="mt-4 text-sm" style={{ color: "var(--muted-fg)", whiteSpace: "pre-line" }}>
          {description}
        </p>

        <div className="mt-4 surface-inner p-3">
          <label htmlFor="confirm-phrase-input" className="block text-xs font-semibold mb-1.5">
            {typeHint}{" "}
            <code className="font-mono-num px-1.5 py-0.5 rounded bg-black/5">
              {requiredPhrase}
            </code>
          </label>
          <input
            id="confirm-phrase-input"
            ref={inputRef}
            type="text"
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            className="w-full rounded-[10px] px-3 py-2 text-sm font-mono-num"
            style={{
              backgroundColor: "var(--card)",
              color: "var(--fg)",
              border: "1px solid var(--border)",
            }}
            autoComplete="off"
          />
        </div>

        <div className="mt-5 flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onCancel}>
            {cancelLabel}
          </button>
          <button
            type="button"
            className={danger ? "btn-danger" : "btn-primary"}
            disabled={!matched}
            onClick={onConfirm}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
