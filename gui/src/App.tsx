import { useState, useEffect, useCallback } from "react";
import {
  LayoutDashboard,
  Layers,
  Archive,
  HardDrive,
  GitBranch,
  Radio,
  Settings,
  Sun,
  Moon,
  RefreshCw,
  CheckCircle2,
  AlertCircle,
} from "lucide-react";
import type {
  CacheSweepReportDto,
  GuiActionResultDto,
  GuiDedupePreviewDto,
  GuiGitHubReportDto,
  GuiOverviewDto,
  GuiProgressEventDto,
  GuiPrunePageDto,
  GuiSettingsDto,
  LocaleCode,
  PortListenerEntry,
  PortsReportDto,
  ThemeMode,
  ViewId,
} from "./types";
import { createTranslator } from "./i18n";
import { api } from "./api";
import { formatBytes } from "./format";
import { OverviewView } from "./views/OverviewView";
import { DedupeView } from "./views/DedupeView";
import { PruneView } from "./views/PruneView";
import { CachesView } from "./views/CachesView";
import { GithubView } from "./views/GithubView";
import { PortsView } from "./views/PortsView";
import { SettingsView } from "./views/SettingsView";

const NAV_ITEMS: { id: ViewId; icon: typeof LayoutDashboard; labelKey: Parameters<ReturnType<typeof createTranslator>>[0] }[] = [
  { id: "overview", icon: LayoutDashboard, labelKey: "navOverview" },
  { id: "dedupe", icon: Layers, labelKey: "navDedupe" },
  { id: "prune", icon: Archive, labelKey: "navPrune" },
  { id: "caches", icon: HardDrive, labelKey: "navCaches" },
  { id: "github", icon: GitBranch, labelKey: "navGithub" },
  { id: "ports", icon: Radio, labelKey: "navPorts" },
  { id: "settings", icon: Settings, labelKey: "navSettings" },
];

export function App() {
  const [view, setView] = useState<ViewId>("overview");
  const [theme, setTheme] = useState<ThemeMode>("light");
  const [locale, setLocale] = useState<LocaleCode>("en");
  const t = createTranslator(locale);

  const [overview, setOverview] = useState<GuiOverviewDto | null>(null);
  const [dedupe, setDedupe] = useState<GuiDedupePreviewDto | null>(null);
  const [prune, setPrune] = useState<GuiPrunePageDto | null>(null);
  const [caches, setCaches] = useState<CacheSweepReportDto | null>(null);
  const [github, setGithub] = useState<GuiGitHubReportDto | null>(null);
  const [ports, setPorts] = useState<PortsReportDto | null>(null);
  const [settings, setSettings] = useState<GuiSettingsDto | null>(null);

  const [banner, setBanner] = useState<{ kind: "ok" | "err"; text: string; token?: string | null } | null>(null);
  const [progress, setProgress] = useState<GuiProgressEventDto | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    api.onProgress((ev) => setProgress(ev)).then((fn) => {
      unlisten = fn;
    }).catch(() => {});
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  const showResult = (res: GuiActionResultDto) => {
    setBanner({ kind: "ok", text: res.summary, token: res.undo_token });
  };

  const showErr = (e: unknown) => {
    setBanner({ kind: "err", text: `${t("errorPrefix")}: ${String(e)}` });
  };

  const loadView = useCallback(async (target: ViewId) => {
    try {
      switch (target) {
        case "overview":
          setOverview(await api.getOverview());
          break;
        case "dedupe":
          setDedupe(await api.getDedupePreview("", 0, 200));
          break;
        case "prune":
          setPrune(await api.getPrunePage("", 0, 200));
          break;
        case "caches":
          setCaches(await api.getCaches());
          break;
        case "github":
          setGithub(await api.getGitHubReport());
          break;
        case "ports":
          setPorts(await api.getPorts());
          break;
        case "settings":
          setSettings(await api.getSettings());
          break;
      }
    } catch (e) {
      showErr(e);
    }
  }, []);

  useEffect(() => {
    void loadView(view);
  }, [view, loadView]);

  const handleDedupeSearch = useCallback(async (q: string) => {
    try {
      setDedupe(await api.getDedupePreview(q, 0, 200));
    } catch (e) {
      showErr(e);
    }
  }, []);

  const handlePruneSearch = useCallback(async (q: string) => {
    try {
      setPrune(await api.getPrunePage(q, 0, 200));
    } catch (e) {
      showErr(e);
    }
  }, []);

  const handleScan = async () => {
    try {
      showResult(await api.startScan());
      setTimeout(() => void loadView("overview"), 600);
    } catch (e) {
      showErr(e);
    }
  };

  const handleApplyDedupe = async (root: string) => {
    try {
      showResult(await api.applyDedupe(root, true));
      await loadView("dedupe");
    } catch (e) {
      showErr(e);
    }
  };

  const handleUndo = async () => {
    try {
      showResult(await api.undoBatch());
      await loadView(view);
    } catch (e) {
      showErr(e);
    }
  };

  const handlePrune = async (root: string) => {
    try {
      showResult(await api.applyPrune(root, true));
      await loadView("prune");
    } catch (e) {
      showErr(e);
    }
  };

  const handleWake = async (root: string) => {
    try {
      showResult(await api.wakeProject(root));
      await loadView("prune");
    } catch (e) {
      showErr(e);
    }
  };

  const handleSweep = async (categories: string[]) => {
    try {
      showResult(await api.sweepCacheCategories(categories, true));
      await loadView("caches");
    } catch (e) {
      showErr(e);
    }
  };

  const handleStopPort = async (entry: PortListenerEntry) => {
    try {
      showResult(
        await api.stopPortProcess(entry.port, entry.pid, entry.start_time, entry.cmdline, true)
      );
      await loadView("ports");
    } catch (e) {
      showErr(e);
    }
  };

  const handleSaveSettings = async (
    capGb: number,
    quietStart: string,
    quietEnd: string,
    autoPrune: boolean
  ) => {
    try {
      showResult(await api.saveSettings(capGb, quietStart, quietEnd, autoPrune));
      await loadView("settings");
    } catch (e) {
      showErr(e);
    }
  };

  const handleApplyEnv = async () => {
    try {
      showResult(await api.applyEnvSetup(true));
      await loadView("settings");
    } catch (e) {
      showErr(e);
    }
  };

  const handleRevertEnv = async () => {
    try {
      showResult(await api.revertEnvSetup(true));
      await loadView("settings");
    } catch (e) {
      showErr(e);
    }
  };

  const handleUninstall = async (purgeStore: boolean) => {
    try {
      showResult(await api.uninstallPurge(purgeStore, true));
    } catch (e) {
      showErr(e);
    }
  };

  return (
    <div className="h-screen flex flex-col overflow-hidden">
      <a href="#main-content" className="skip-link">
        {t("skipToMain")}
      </a>

      {/* Sticky 56px app bar */}
      <header
        className="h-[56px] shrink-0 px-4 flex items-center justify-between gap-4 border-b"
        style={{ backgroundColor: "var(--card)", borderColor: "var(--border)" }}
      >
        <div className="flex items-center gap-3">
          <div
            className="h-7 w-7 rounded-full flex items-center justify-center"
            style={{ background: "linear-gradient(135deg, var(--primary), var(--lavender-active))" }}
            aria-hidden="true"
          >
            <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: "var(--sage)" }} />
          </div>
          <span className="font-extrabold tracking-tight text-sm">{t("brand")}</span>
          <span className="surface-inner pill px-2.5 py-0.5 text-[11px] font-semibold">
            {t("scopeLocal")}
          </span>
          <span className="surface-inner pill px-2.5 py-0.5 text-[11px] font-semibold">
            {t("scopeReadOnly")}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <span className="surface-inner pill px-3 py-1 text-[11px] font-mono-num flex items-center gap-2">
            <span
              className="live-dot"
              style={{
                backgroundColor: overview?.daemon_running ? "var(--sage-deep)" : "var(--lavender-active)",
              }}
              aria-hidden="true"
            />
            {overview?.daemon_active_job
              ? `${t("statusBusy")}: ${overview.daemon_active_job}`
              : overview?.daemon_running
                ? `${t("statusDaemon")} ${overview.daemon_pid}`
                : t("statusIdle")}
          </span>
          <button
            type="button"
            className="btn-secondary !p-2"
            onClick={() => void loadView(view)}
            aria-label={t("refresh")}
          >
            <RefreshCw size={15} aria-hidden="true" />
          </button>
          <button
            type="button"
            className="btn-secondary !p-2"
            onClick={() => setTheme((m) => (m === "light" ? "dark" : "light"))}
            aria-label={t("themeToggle")}
          >
            {theme === "light" ? <Moon size={15} aria-hidden="true" /> : <Sun size={15} aria-hidden="true" />}
          </button>
        </div>
      </header>

      {/* 46px menu strip */}
      <div
        className="h-[46px] shrink-0 px-4 flex items-center gap-2 overflow-x-auto border-b"
        style={{ backgroundColor: "var(--card)", borderColor: "var(--border)" }}
        role="tablist"
      >
        {NAV_ITEMS.map((item) => {
          const active = view === item.id;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setView(item.id)}
              className="pill px-3.5 py-1.5 text-xs font-semibold cursor-pointer border-0 transition-colors"
              style={{
                backgroundColor: active ? "var(--primary)" : "transparent",
                color: active ? "var(--primary-fg)" : "var(--muted-fg)",
              }}
            >
              {t(item.labelKey)}
            </button>
          );
        })}
      </div>

      {/* Main layout: 264px inset sidebar + canvas panel */}
      <div className="flex-1 min-h-0 p-3 flex gap-3 overflow-hidden">
        <nav className="sidebar-shell p-3 flex flex-col gap-1 overflow-y-auto" aria-label="Primary">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setView(item.id)}
                aria-current={active ? "page" : undefined}
                className="w-full flex items-center gap-3 px-3.5 py-2.5 rounded-[14px] text-sm font-semibold cursor-pointer border-0 text-left transition-colors"
                style={{
                  backgroundColor: active ? "rgba(95, 82, 196, 0.14)" : "transparent",
                  color: active ? "var(--lavender-active)" : "var(--fg)",
                }}
              >
                <Icon size={17} aria-hidden="true" className="shrink-0" />
                <span className="sidebar-label truncate">{t(item.labelKey)}</span>
              </button>
            );
          })}
        </nav>

        <main id="main-content" className="canvas-panel flex-1 min-w-0 overflow-y-auto p-6">
          {banner && (
            <div
              className="mb-4 surface-card px-4 py-3 flex items-center justify-between gap-3 text-xs"
              style={{
                borderColor: banner.kind === "err" ? "var(--danger)" : "var(--sage-deep)",
                color: banner.kind === "err" ? "var(--danger)" : "var(--fg)",
              }}
              role="status"
            >
              <div className="flex items-center gap-2 min-w-0">
                {banner.kind === "err" ? (
                  <AlertCircle size={16} aria-hidden="true" />
                ) : (
                  <CheckCircle2 size={16} style={{ color: "var(--sage-deep)" }} aria-hidden="true" />
                )}
                <span className="truncate">{banner.text}</span>
                {banner.token && (
                  <span className="surface-inner pill px-2 py-0.5 font-mono-num shrink-0">
                    {t("undoTokenLabel")}: {banner.token}
                  </span>
                )}
              </div>
              <button type="button" className="btn-secondary !py-1 !px-2.5 !text-[11px]" onClick={() => setBanner(null)}>
                {t("close")}
              </button>
            </div>
          )}

          {view === "overview" && (
            <OverviewView
              data={overview}
              t={t}
              onScan={() => void handleScan()}
              onRefresh={() => void loadView("overview")}
            />
          )}
          {view === "dedupe" && (
            <DedupeView
              data={dedupe}
              t={t}
              onSearch={(q) => void handleDedupeSearch(q)}
              onApplyProject={(r) => void handleApplyDedupe(r)}
              onUndoLast={() => void handleUndo()}
            />
          )}
          {view === "prune" && (
            <PruneView
              data={prune}
              t={t}
              onSearch={(q) => void handlePruneSearch(q)}
              onPrune={(r) => void handlePrune(r)}
              onWake={(r) => void handleWake(r)}
              onUndo={() => void handleUndo()}
            />
          )}
          {view === "caches" && (
            <CachesView data={caches} t={t} onSweep={(c) => void handleSweep(c)} />
          )}
          {view === "github" && <GithubView data={github} t={t} />}
          {view === "ports" && (
            <PortsView
              data={ports}
              t={t}
              onRefresh={() => void loadView("ports")}
              onStop={(e) => void handleStopPort(e)}
            />
          )}
          {view === "settings" && (
            <SettingsView
              data={settings}
              locale={locale}
              theme={theme}
              t={t}
              onLocaleChange={setLocale}
              onThemeChange={setTheme}
              onSaveConfig={(c, qs, qe, ap) => void handleSaveSettings(c, qs, qe, ap)}
              onApplyEnv={() => void handleApplyEnv()}
              onRevertEnv={() => void handleRevertEnv()}
              onUninstall={(p) => void handleUninstall(p)}
            />
          )}
        </main>
      </div>

      {/* 32px mono status bar with live dot */}
      <footer
        className="h-[32px] shrink-0 px-4 flex items-center justify-between gap-4 border-t text-[11px] font-mono-num"
        style={{ backgroundColor: "var(--card)", borderColor: "var(--border)", color: "var(--muted-fg)" }}
      >
        <div className="flex items-center gap-2 min-w-0 truncate">
          <span
            className="live-dot shrink-0"
            style={{ backgroundColor: progress?.phase && progress.phase !== "done" ? "var(--lavender-active)" : "var(--sage-deep)" }}
            aria-hidden="true"
          />
          <span className="truncate">
            {progress
              ? `${progress.phase} · ${progress.current}/${progress.total} · ${formatBytes(progress.bytes)}${progress.eta_secs !== null ? ` · ETA ${progress.eta_secs}s` : ""}`
              : overview
                ? `store: ${overview.store_root} · ${formatBytes(overview.store_allocated_bytes)}`
                : t("loading")}
          </span>
        </div>
        <div className="shrink-0">
          {overview ? `projects=${overview.project_count} · scans=${overview.scan_count}` : "—"}
        </div>
      </footer>
    </div>
  );
}
