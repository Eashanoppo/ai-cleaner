import { useState } from "react";
import { RefreshCw, Square, ShieldCheck } from "lucide-react";
import type { PortsReportDto, PortListenerEntry } from "../types";
import type { TranslationKeys } from "../i18n";
import { formatAge, formatBytes } from "../format";
import { VirtualTable } from "../components/VirtualTable";
import { ConfirmModal } from "../components/ConfirmModal";

interface PortsViewProps {
  data: PortsReportDto | null;
  t: (k: TranslationKeys) => string;
  onRefresh: () => void;
  onStop: (entry: PortListenerEntry) => void;
}

export function PortsView({ data, t, onRefresh, onStop }: PortsViewProps) {
  const [pending, setPending] = useState<PortListenerEntry | null>(null);

  if (!data) {
    return (
      <div className="surface-card p-10 text-center text-sm" style={{ color: "var(--muted-fg)" }}>
        {t("loading")}
      </div>
    );
  }

  const allEntries = [...data.dev_servers, ...data.proxy_forwarded, ...data.other_listeners];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="eyebrow">{t("portsEyebrow")}</div>
          <h1 className="page-title mt-1">{t("portsTitle")}</h1>
          <p className="mt-1.5 text-sm m-0" style={{ color: "var(--muted-fg)" }}>
            {t("portsSubtitle")}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <span className="surface-inner pill px-3 py-1.5 text-xs flex items-center gap-1.5">
            <ShieldCheck size={14} style={{ color: "var(--sage-deep)" }} aria-hidden="true" />
            <span>{t("portsExcluded")}:</span>
            <strong className="font-mono-num">{data.excluded_count}</strong>
          </span>
          <button type="button" className="btn-secondary" onClick={onRefresh}>
            <RefreshCw size={14} aria-hidden="true" />
            {t("refresh")}
          </button>
        </div>
      </div>

      <section className="surface-card enter-card overflow-hidden">
        <VirtualTable
          rows={allEntries}
          getKey={(r) => `${r.protocol}:${r.local_ip}:${r.port}:${r.pid}`}
          emptyState={
            <div className="text-sm" style={{ color: "var(--muted-fg)" }}>
              {t("portsEmpty")}
            </div>
          }
          header={
            <div className="grid grid-cols-12 gap-2 w-full">
              <div className="col-span-1">{t("colPort")}</div>
              <div className="col-span-1">{t("colPid")}</div>
              <div className="col-span-2">{t("colProcess")}</div>
              <div className="col-span-2">{t("colProject")}</div>
              <div className="col-span-1 text-right">{t("colAge")}</div>
              <div className="col-span-1 text-right">{t("colRam")}</div>
              <div className="col-span-3">{t("colExposure")}</div>
              <div className="col-span-1 text-right">{t("colActions")}</div>
            </div>
          }
          renderRow={(entry) => {
            const isProxy = entry.disposition.kind === "proxy_forwarded";
            const exposureColor =
              entry.exposure === "wildcard_exposed" ? "var(--warn)" : "var(--muted-fg)";
            const projLabel = entry.project_root
              ? entry.project_root.split(/[\\/]/).pop()
              : "—";
            return (
              <div className="grid grid-cols-12 gap-2 w-full items-center text-xs">
                <div className="col-span-1 font-mono-num font-bold">{entry.port}</div>
                <div className="col-span-1 font-mono-num">{entry.pid}</div>
                <div className="col-span-2 font-mono-num truncate" title={entry.cmdline}>
                  {entry.process_name}
                </div>
                <div className="col-span-2 truncate" title={entry.project_root ?? undefined}>
                  {projLabel}
                </div>
                <div className="col-span-1 text-right font-mono-num">{formatAge(entry.age_secs)}</div>
                <div className="col-span-1 text-right font-mono-num">
                  ~{formatBytes(entry.approx_ram_bytes)}
                </div>
                <div className="col-span-3 truncate text-[11px]" style={{ color: exposureColor }}>
                  {isProxy
                    ? t("portsProxyNote")
                    : `${entry.exposure} (${entry.local_ip})`}
                </div>
                <div className="col-span-1 text-right">
                  {isProxy ? (
                    <span className="text-[11px]" style={{ color: "var(--muted-fg)" }}>—</span>
                  ) : (
                    <button
                      type="button"
                      className="btn-danger !py-1 !px-2.5 !text-[11px]"
                      onClick={() => setPending(entry)}
                    >
                      <Square size={10} aria-hidden="true" />
                      {t("portsStop")}
                    </button>
                  )}
                </div>
              </div>
            );
          }}
        />
        <div
          className="px-4 py-2.5 text-[11px] font-mono-num border-t"
          style={{ borderColor: "var(--border)", color: "var(--muted-fg)" }}
        >
          {data.ram_note}
        </div>
      </section>

      <ConfirmModal
        open={pending !== null}
        title={t("portsStop")}
        description={
          pending
            ? `Port: ${pending.port} | PID: ${pending.pid}\nProcess: ${pending.process_name}\nProject: ${pending.project_root ?? "unassociated"}\nAge: ${formatAge(pending.age_secs)}\nTOCTOU guard will verify start_time and cmdline right before signalling.`
            : ""
        }
        requiredPhrase={pending ? String(pending.port) : "0"}
        confirmLabel={t("confirmAction")}
        cancelLabel={t("confirmCancel")}
        typeHint={t("confirmTypeHint")}
        closeLabel={t("close")}
        onCancel={() => setPending(null)}
        onConfirm={() => {
          if (pending) onStop(pending);
          setPending(null);
        }}
      />
    </div>
  );
}
