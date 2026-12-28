import { useState } from "react";
import { HardDrive, AlertTriangle, Trash2 } from "lucide-react";
import type { CacheSweepReportDto } from "../types";
import type { TranslationKeys } from "../i18n";
import { formatBytes } from "../format";
import { ConfirmModal } from "../components/ConfirmModal";

interface CachesViewProps {
  data: CacheSweepReportDto | null;
  t: (k: TranslationKeys) => string;
  onSweep: (categories: string[]) => void;
}

export function CachesView({ data, t, onSweep }: CachesViewProps) {
  const [selected, setSelected] = useState<string[]>([]);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const toggle = (cat: string) => {
    setSelected((prev) => (prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]));
  };

  if (!data) {
    return (
      <div className="surface-card p-10 text-center text-sm" style={{ color: "var(--muted-fg)" }}>
        {t("loading")}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="eyebrow">{t("cachesEyebrow")}</div>
          <h1 className="page-title mt-1">{t("cachesTitle")}</h1>
          <p className="mt-1.5 text-sm m-0" style={{ color: "var(--muted-fg)" }}>
            {t("cachesSubtitle")}
          </p>
        </div>
        <button
          type="button"
          className="btn-danger"
          disabled={selected.length === 0}
          onClick={() => setConfirmOpen(true)}
        >
          <Trash2 size={14} aria-hidden="true" />
          {t("cachesSweep")} ({selected.length})
        </button>
      </div>

      {data.categories.length === 0 ? (
        <div className="surface-card p-10 text-center text-sm" style={{ color: "var(--muted-fg)" }}>
          {t("cachesEmpty")}
        </div>
      ) : (
        <section className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {data.categories.map((cat, idx) => {
            const locked = cat.open_handle_pids.length > 0;
            const disabled = !cat.exists || locked;
            const checked = selected.includes(cat.category);
            return (
              <div
                key={cat.category}
                className="surface-card enter-card hover-lift p-5 flex flex-col gap-3"
                style={{ animationDelay: `${idx * 30}ms`, opacity: cat.exists ? 1 : 0.65 }}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <HardDrive size={16} aria-hidden="true" style={{ color: "var(--lavender-deep)" }} />
                    <span className="font-bold capitalize">{cat.category}</span>
                  </div>
                  <label className="flex items-center gap-1.5 text-xs cursor-pointer">
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={disabled}
                      onChange={() => toggle(cat.category)}
                      aria-label={`${t("cachesSelect")} ${cat.category}`}
                    />
                  </label>
                </div>

                <div className="kpi-number" style={{ fontSize: "28px" }}>
                  {formatBytes(cat.allocated_bytes)}
                </div>

                <div className="font-mono-num text-[11px] truncate" style={{ color: "var(--muted-fg)" }} title={cat.path}>
                  {cat.exists ? cat.path : t("cachesMissing")}
                </div>

                <div className="text-[11px] font-mono-num" style={{ color: "var(--muted-fg)" }}>
                  {cat.file_count} files · apparent {formatBytes(cat.apparent_bytes)}
                </div>

                {locked && (
                  <div
                    className="surface-inner px-3 py-1.5 text-[11px] flex items-center gap-1.5"
                    style={{ color: "var(--danger)" }}
                  >
                    <AlertTriangle size={12} aria-hidden="true" />
                    <span>
                      {t("cachesOpenHandles")}: {cat.open_handle_pids.join(", ")}
                    </span>
                  </div>
                )}

                {cat.warning && (
                  <div
                    className="surface-inner px-3 py-1.5 text-[11px]"
                    style={{ color: "var(--warn)", backgroundColor: "var(--warn-bg)" }}
                  >
                    {cat.warning}
                  </div>
                )}
              </div>
            );
          })}
        </section>
      )}

      <ConfirmModal
        open={confirmOpen}
        title={t("cachesSweep")}
        description={`This will permanently delete the selected cache directories:\n${selected.join(", ")}\nCategories with open handles are automatically skipped by the daemon.`}
        requiredPhrase="SWEEP"
        confirmLabel={t("confirmAction")}
        cancelLabel={t("confirmCancel")}
        typeHint={t("confirmTypeHint")}
        closeLabel={t("close")}
        onCancel={() => setConfirmOpen(false)}
        onConfirm={() => {
          onSweep(selected);
          setSelected([]);
          setConfirmOpen(false);
        }}
      />
    </div>
  );
}
