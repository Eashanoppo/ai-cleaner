import { useState, useEffect } from "react";
import { Archive, Play, RotateCcw, Search } from "lucide-react";
import type { GuiPrunePageDto, GuiPruneRowDto } from "../types";
import type { TranslationKeys } from "../i18n";
import { formatBytes } from "../format";
import { VirtualTable } from "../components/VirtualTable";
import { ConfirmModal } from "../components/ConfirmModal";

interface PruneViewProps {
  data: GuiPrunePageDto | null;
  t: (k: TranslationKeys) => string;
  onSearch: (q: string) => void;
  onPrune: (root: string) => void;
  onWake: (root: string) => void;
  onUndo: () => void;
}

function badgeStyle(badge: string): { bg: string; color: string } {
  switch (badge) {
    case "Active":
      return { bg: "rgba(95, 143, 106, 0.16)", color: "var(--sage-deep)" };
    case "14d Idle":
      return { bg: "rgba(124, 111, 214, 0.16)", color: "var(--lavender-active)" };
    case "Hibernated":
      return { bg: "rgba(165, 155, 243, 0.2)", color: "var(--lavender-deep)" };
    case "No Lockfile":
      return { bg: "var(--warn-bg)", color: "var(--warn)" };
    case "Cloud-Synced":
      return { bg: "rgba(91, 141, 239, 0.15)", color: "#4c7bd9" };
    default:
      return { bg: "var(--muted)", color: "var(--muted-fg)" };
  }
}

export function PruneView({
  data,
  t,
  onSearch,
  onPrune,
  onWake,
  onUndo,
}: PruneViewProps) {
  const [query, setQuery] = useState("");
  const [pending, setPending] = useState<GuiPruneRowDto | null>(null);

  useEffect(() => {
    const id = setTimeout(() => onSearch(query), 200);
    return () => clearTimeout(id);
  }, [query, onSearch]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="eyebrow">{t("pruneEyebrow")}</div>
          <h1 className="page-title mt-1">{t("pruneTitle")}</h1>
          <p className="mt-1.5 text-sm m-0" style={{ color: "var(--muted-fg)" }}>
            {t("pruneSubtitle")}
          </p>
        </div>
        <button type="button" className="btn-secondary" onClick={onUndo}>
          <RotateCcw size={14} aria-hidden="true" />
          {t("undoAction")}
        </button>
      </div>

      <section className="surface-card enter-card overflow-hidden">
        <div
          className="px-4 py-3 flex flex-wrap items-center justify-between gap-3 border-b"
          style={{ borderColor: "var(--border)" }}
        >
          <div className="text-xs font-mono-num" style={{ color: "var(--muted-fg)" }}>
            {data ? `${data.total_rows} project(s) · auto-prune: ${data.auto_prune_enabled ? "ON" : "OFF"}` : t("loading")}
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
              placeholder={t("pruneSearch")}
              aria-label={t("pruneSearch")}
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
              {t("pruneEmpty")}
            </div>
          }
          header={
            <div className="grid grid-cols-12 gap-3 w-full">
              <div className="col-span-4">{t("colProject")}</div>
              <div className="col-span-2">{t("colStatus")}</div>
              <div className="col-span-1 text-right">{t("colIdle")}</div>
              <div className="col-span-2 text-right">{t("colAllocated")}</div>
              <div className="col-span-3 text-right">{t("colActions")}</div>
            </div>
          }
          renderRow={(row) => {
            const st = badgeStyle(row.status_badge);
            return (
              <div className="grid grid-cols-12 gap-3 w-full items-center text-xs">
                <div className="col-span-4 min-w-0">
                  <div className="font-semibold truncate">{row.project_name}</div>
                  <div className="text-[11px] truncate" style={{ color: "var(--muted-fg)" }}>
                    {row.eligible_dirs.length > 0
                      ? `Eligible: ${row.eligible_dirs.join(", ")}`
                      : row.skip_reason ?? row.project_root}
                  </div>
                </div>
                <div className="col-span-2">
                  <span
                    className="pill px-2.5 py-0.5 font-semibold text-[11px]"
                    style={{ backgroundColor: st.bg, color: st.color }}
                  >
                    {row.status_badge}
                  </span>
                </div>
                <div className="col-span-1 text-right font-mono-num">{row.idle_days}d</div>
                <div className="col-span-2 text-right font-mono-num">
                  {formatBytes(row.eligible_allocated_bytes || row.allocated_bytes)}
                </div>
                <div className="col-span-3 flex justify-end gap-1.5">
                  {row.can_wake && (
                    <button
                      type="button"
                      className="btn-primary !py-1 !px-3 !text-xs"
                      onClick={() => onWake(row.project_root)}
                    >
                      <Play size={12} aria-hidden="true" />
                      {t("wakeAction")}
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn-secondary !py-1 !px-3 !text-xs"
                    disabled={!row.can_prune}
                    onClick={() => setPending(row)}
                  >
                    <Archive size={12} aria-hidden="true" />
                    {t("pruneApply")}
                  </button>
                </div>
              </div>
            );
          }}
        />
      </section>

      <ConfirmModal
        open={pending !== null}
        title={t("pruneApply")}
        description={
          pending
            ? `This writes prune-manifest.json first, then atomically renames eligible directories into same-filesystem quarantine:\n${pending.project_root}\nDirectories: ${pending.eligible_dirs.join(", ")}\nAllocated bytes: ${formatBytes(pending.eligible_allocated_bytes)}`
            : ""
        }
        requiredPhrase={pending ? pending.project_name : "CONFIRM"}
        confirmLabel={t("confirmAction")}
        cancelLabel={t("confirmCancel")}
        typeHint={t("confirmTypeHint")}
        closeLabel={t("close")}
        onCancel={() => setPending(null)}
        onConfirm={() => {
          if (pending) onPrune(pending.project_root);
          setPending(null);
        }}
      />
    </div>
  );
}
