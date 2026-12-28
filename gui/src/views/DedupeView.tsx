import { useState, useEffect } from "react";
import { Layers, RotateCcw, Search } from "lucide-react";
import type { GuiDedupePreviewDto, GuiDedupeRowDto } from "../types";
import type { TranslationKeys } from "../i18n";
import { formatBytes } from "../format";
import { VirtualTable } from "../components/VirtualTable";
import { ConfirmModal } from "../components/ConfirmModal";

interface DedupeViewProps {
  data: GuiDedupePreviewDto | null;
  t: (k: TranslationKeys) => string;
  onSearch: (q: string) => void;
  onApplyProject: (root: string) => void;
  onUndoLast: () => void;
}

export function DedupeView({
  data,
  t,
  onSearch,
  onApplyProject,
  onUndoLast,
}: DedupeViewProps) {
  const [query, setQuery] = useState("");
  const [pending, setPending] = useState<GuiDedupeRowDto | null>(null);

  useEffect(() => {
    const id = setTimeout(() => onSearch(query), 200);
    return () => clearTimeout(id);
  }, [query, onSearch]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="eyebrow">{t("dedupeEyebrow")}</div>
          <h1 className="page-title mt-1">{t("dedupeTitle")}</h1>
          <p className="mt-1.5 text-sm m-0" style={{ color: "var(--muted-fg)" }}>
            {t("dedupeSubtitle")}
          </p>
        </div>
        <button type="button" className="btn-secondary" onClick={onUndoLast}>
          <RotateCcw size={14} aria-hidden="true" />
          {t("dedupeUndo")}
        </button>
      </div>

      {/* Grouped skip reasons */}
      {data && data.skip_groups.length > 0 && (
        <section className="surface-card enter-card p-5">
          <div className="section-label mb-3">{t("dedupeSkipReasons")}</div>
          <div className="flex flex-wrap gap-2">
            {data.skip_groups.map((g) => (
              <span
                key={g.reason}
                className="surface-inner pill px-3 py-1.5 text-xs flex items-center gap-2"
              >
                <span>{g.reason}</span>
                <span className="font-mono-num font-bold">{g.count}</span>
              </span>
            ))}
          </div>
        </section>
      )}

      {/* Search & virtualised plan table */}
      <section className="surface-card enter-card overflow-hidden">
        <div
          className="px-4 py-3 flex flex-wrap items-center justify-between gap-3 border-b"
          style={{ borderColor: "var(--border)" }}
        >
          <div className="flex items-center gap-2 text-xs font-semibold">
            <Layers size={14} aria-hidden="true" />
            <span>{t("dedupePreviewLabel")}</span>
            {data && (
              <span className="font-mono-num" style={{ color: "var(--muted-fg)" }}>
                ({data.total_rows} · {formatBytes(data.total_reclaimable_allocated_bytes)})
              </span>
            )}
          </div>
          <div className="relative">
            <Search
              size={14}
              aria-hidden="true"
              className="absolute left-3 top-1/2 -translate-y-1/2"
              style={{ color: "var(--muted-fg)" }}
            />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t("dedupeSearch")}
              aria-label={t("dedupeSearch")}
              className="pill pl-8 pr-3 py-1.5 text-xs w-64"
              style={{
                backgroundColor: "var(--muted)",
                color: "var(--fg)",
                border: "1px solid var(--border)",
              }}
            />
          </div>
        </div>

        <VirtualTable
          rows={data?.rows ?? []}
          getKey={(r) => r.project_root}
          emptyState={
            <div className="text-sm" style={{ color: "var(--muted-fg)" }}>
              {t("dedupeEmpty")}
            </div>
          }
          header={
            <div className="grid grid-cols-12 gap-3 w-full">
              <div className="col-span-4">{t("colProject")}</div>
              <div className="col-span-2 text-right">{t("colFiles")}</div>
              <div className="col-span-2 text-right">{t("colReclaimable")}</div>
              <div className="col-span-2">{t("colStatus")}</div>
              <div className="col-span-2 text-right">{t("colActions")}</div>
            </div>
          }
          renderRow={(row) => (
            <div className="grid grid-cols-12 gap-3 w-full items-center text-xs">
              <div className="col-span-4 min-w-0">
                <div className="font-semibold truncate">{row.project_name}</div>
                <div className="font-mono-num truncate text-[11px]" style={{ color: "var(--muted-fg)" }}>
                  {row.skip_reason ?? row.project_root}
                </div>
              </div>
              <div className="col-span-2 text-right font-mono-num">{row.files_candidate}</div>
              <div className="col-span-2 text-right font-mono-num">
                {formatBytes(row.reclaimable_allocated_bytes)}
              </div>
              <div className="col-span-2">
                <span
                  className="pill px-2.5 py-0.5 font-semibold text-[11px]"
                  style={{
                    backgroundColor:
                      row.status === "ready" ? "rgba(95, 143, 106, 0.16)" : "var(--muted)",
                    color: row.status === "ready" ? "var(--sage-deep)" : "var(--muted-fg)",
                  }}
                >
                  {row.status}
                </span>
              </div>
              <div className="col-span-2 text-right">
                <button
                  type="button"
                  className="btn-primary !py-1 !px-3 !text-xs"
                  disabled={row.status !== "ready"}
                  onClick={() => setPending(row)}
                >
                  {t("dedupeApply")}
                </button>
              </div>
            </div>
          )}
        />
      </section>

      <ConfirmModal
        open={pending !== null}
        title={t("dedupeApply")}
        description={
          pending
            ? `This will atomically replace duplicate files inside:\n${pending.project_root}\nFiles examined: ${pending.files_candidate} | Estimated reclaimable: ${formatBytes(pending.reclaimable_allocated_bytes)}\nStrategy: ${pending.strategy}\nAn undo token will be emitted after completion.`
            : ""
        }
        requiredPhrase={pending ? pending.project_name : "CONFIRM"}
        confirmLabel={t("confirmAction")}
        cancelLabel={t("confirmCancel")}
        typeHint={t("confirmTypeHint")}
        closeLabel={t("close")}
        onCancel={() => setPending(null)}
        onConfirm={() => {
          if (pending) onApplyProject(pending.project_root);
          setPending(null);
        }}
      />
    </div>
  );
}
