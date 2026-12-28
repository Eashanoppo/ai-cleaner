import { RefreshCw, ScanSearch, CheckCircle2, XCircle } from "lucide-react";
import type { GuiOverviewDto } from "../types";
import type { TranslationKeys } from "../i18n";
import { formatBytes } from "../format";
import { SpaceByProjectBars, PruneOutcomesDonut } from "../components/OverviewCharts";

interface OverviewViewProps {
  data: GuiOverviewDto | null;
  t: (k: TranslationKeys) => string;
  onScan: () => void;
  onRefresh: () => void;
}

export function OverviewView({ data, t, onScan, onRefresh }: OverviewViewProps) {
  if (!data) {
    return (
      <div className="surface-card p-10 text-center text-sm" style={{ color: "var(--muted-fg)" }}>
        {t("loading")}
      </div>
    );
  }

  const ecoEntries = Object.entries(data.ecosystems);
  const ecoLine =
    ecoEntries.length > 0
      ? ecoEntries.map(([k, v]) => `${k}: ${v}`).join(" · ")
      : "—";

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="eyebrow">{t("overviewEyebrow")}</div>
          <h1 className="page-title mt-1">{t("overviewTitle")}</h1>
          <p className="mt-1.5 text-sm m-0" style={{ color: "var(--muted-fg)" }}>
            {t("overviewSubtitle")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button type="button" className="btn-secondary" onClick={onRefresh}>
            <RefreshCw size={14} aria-hidden="true" />
            {t("refresh")}
          </button>
          <button type="button" className="btn-primary" onClick={onScan}>
            <ScanSearch size={14} aria-hidden="true" />
            {t("scanNow")}
          </button>
        </div>
      </div>

      {/* Hero card with real measured headline figure */}
      <section className="surface-card enter-card p-7" style={{ animationDelay: "0ms" }}>
        <div className="section-label">{t("heroLabel")}</div>
        <div className="mt-2 flex flex-wrap items-baseline justify-between gap-4">
          <div className="kpi-number" style={{ fontSize: "48px" }}>
            {formatBytes(data.reclaimable_allocated_bytes)}
          </div>
          <div className="text-sm font-mono-num" style={{ color: "var(--muted-fg)" }}>
            {data.project_count === 0
              ? t("heroMetaEmpty")
              : `${t("heroMetaPrefix")} ${data.project_count} ${t("heroMetaProjects")} · ${t("storeUsed")}: ${formatBytes(data.store_allocated_bytes)}`}
          </div>
        </div>
        {data.warnings.length > 0 && (
          <div className="mt-4 surface-inner p-3 text-xs" style={{ color: "var(--warn)" }}>
            {data.warnings.join(" | ")}
          </div>
        )}
      </section>

      {/* 4-up KPI row */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="surface-card enter-card hover-lift p-5" style={{ animationDelay: "40ms" }}>
          <div className="section-label">{t("kpiReclaimable")}</div>
          <div className="kpi-number mt-2">{formatBytes(data.reclaimable_allocated_bytes)}</div>
          <div className="mt-2 text-xs" style={{ color: "var(--muted-fg)" }}>
            {t("kpiReclaimableSub")}
          </div>
        </div>

        <div className="surface-card enter-card hover-lift p-5" style={{ animationDelay: "80ms" }}>
          <div className="section-label">{t("kpiProjects")}</div>
          <div className="kpi-number mt-2">{data.project_count}</div>
          <div className="mt-2 text-xs font-mono-num" style={{ color: "var(--muted-fg)" }}>
            {ecoLine}
          </div>
        </div>

        <div className="surface-card enter-card hover-lift p-5" style={{ animationDelay: "120ms" }}>
          <div className="section-label">{t("kpiSafety")}</div>
          <div className="kpi-number mt-2">{data.unresolved_preconditions}</div>
          <div className="mt-2 text-xs" style={{ color: "var(--muted-fg)" }}>
            {t("kpiSafetySub")}
          </div>
        </div>

        <div className="surface-card enter-card hover-lift p-5" style={{ animationDelay: "160ms" }}>
          <div className="section-label">{t("kpiHealth")}</div>
          <div className="kpi-number mt-2">
            {data.health_checks_passed}/{data.health_checks_total}
          </div>
          <div className="mt-2 text-xs" style={{ color: "var(--muted-fg)" }}>
            {t("kpiHealthSub")}
          </div>
        </div>
      </section>

      {/* 2-up real visualization row */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="surface-card enter-card p-6" style={{ animationDelay: "200ms" }}>
          <div className="section-label mb-4">{t("chartSpaceByProject")}</div>
          <SpaceByProjectBars items={data.space_by_project} emptyLabel={t("emptyProjectsTitle")} />
        </div>

        <div className="surface-card enter-card p-6" style={{ animationDelay: "240ms" }}>
          <div className="section-label mb-4">{t("chartPruneOutcomes")}</div>
          <PruneOutcomesDonut outcomes={data.prune_outcomes} emptyLabel={t("emptyProjectsTitle")} />
        </div>
      </section>

      {/* Health details */}
      <section className="surface-card enter-card p-6" style={{ animationDelay: "280ms" }}>
        <div className="section-label mb-3">{t("kpiHealth")}</div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
          {data.health_checks.map((chk) => (
            <div
              key={chk.id}
              className="surface-inner px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs"
            >
              <div className="flex items-center gap-2 min-w-0">
                {chk.passed ? (
                  <CheckCircle2 size={15} style={{ color: "var(--sage-deep)" }} aria-hidden="true" />
                ) : (
                  <XCircle size={15} style={{ color: "var(--danger)" }} aria-hidden="true" />
                )}
                <span className="font-semibold">{chk.label}</span>
              </div>
              <span className="font-mono-num truncate" style={{ color: "var(--muted-fg)" }}>
                {chk.detail}
              </span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
