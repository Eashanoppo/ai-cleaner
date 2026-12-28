import { useState, useEffect } from "react";
import { Save, RotateCcw, Terminal, Trash2 } from "lucide-react";
import type { GuiSettingsDto, LocaleCode, ThemeMode } from "../types";
import { LOCALES, type TranslationKeys } from "../i18n";
import { formatBytes } from "../format";
import { ConfirmModal } from "../components/ConfirmModal";

interface SettingsViewProps {
  data: GuiSettingsDto | null;
  locale: LocaleCode;
  theme: ThemeMode;
  t: (k: TranslationKeys) => string;
  onLocaleChange: (loc: LocaleCode) => void;
  onThemeChange: (mode: ThemeMode) => void;
  onSaveConfig: (capGb: number, quietStart: string, quietEnd: string, autoPrune: boolean) => void;
  onApplyEnv: () => void;
  onRevertEnv: () => void;
  onUninstall: (purgeStore: boolean) => void;
}

export function SettingsView({
  data,
  locale,
  theme,
  t,
  onLocaleChange,
  onThemeChange,
  onSaveConfig,
  onApplyEnv,
  onRevertEnv,
  onUninstall,
}: SettingsViewProps) {
  const [capGb, setCapGb] = useState(25);
  const [quietStart, setQuietStart] = useState("22:00");
  const [quietEnd, setQuietEnd] = useState("08:00");
  const [autoPrune, setAutoPrune] = useState(false);
  const [purgeStore, setPurgeStore] = useState(false);
  const [confirmMode, setConfirmMode] = useState<"env_apply" | "env_revert" | "uninstall" | null>(
    null
  );

  useEffect(() => {
    if (data) {
      setCapGb(data.store_size_cap_gb);
      setQuietStart(data.quiet_start);
      setQuietEnd(data.quiet_end);
      setAutoPrune(data.auto_prune_enabled);
    }
  }, [data]);

  if (!data) {
    return (
      <div className="surface-card p-10 text-center text-sm" style={{ color: "var(--muted-fg)" }}>
        {t("loading")}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <div className="eyebrow">{t("settingsEyebrow")}</div>
        <h1 className="page-title mt-1">{t("settingsTitle")}</h1>
        <p className="mt-1.5 text-sm m-0" style={{ color: "var(--muted-fg)" }}>
          {t("settingsSubtitle")}
        </p>
      </div>

      {/* Real OS paths */}
      <section className="surface-card enter-card p-6 space-y-3 text-xs">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="surface-inner p-3">
            <div className="section-label">{t("settingsStorePath")}</div>
            <div className="mt-1 font-mono-num break-all">{data.store_root}</div>
            <div className="mt-1 font-mono-num" style={{ color: "var(--muted-fg)" }}>
              {formatBytes(data.store_allocated_bytes)}
            </div>
          </div>
          <div className="surface-inner p-3">
            <div className="section-label">{t("settingsConfigPath")}</div>
            <div className="mt-1 font-mono-num break-all">{data.config_path}</div>
          </div>
          <div className="surface-inner p-3">
            <div className="section-label">{t("settingsDataDir")}</div>
            <div className="mt-1 font-mono-num break-all">{data.data_dir}</div>
          </div>
        </div>
      </section>

      {/* Config controls + language & theme */}
      <section className="surface-card enter-card p-6 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
          <label className="space-y-1">
            <span className="font-semibold">{t("settingsCapGb")}</span>
            <input
              type="number"
              min={1}
              max={100000}
              value={capGb}
              onChange={(e) => setCapGb(Number(e.target.value))}
              className="w-full rounded-[10px] px-3 py-2 font-mono-num"
              style={{ backgroundColor: "var(--muted)", color: "var(--fg)", border: "1px solid var(--border)" }}
            />
          </label>
          <label className="space-y-1">
            <span className="font-semibold">{t("settingsQuietStart")}</span>
            <input
              type="text"
              value={quietStart}
              onChange={(e) => setQuietStart(e.target.value)}
              className="w-full rounded-[10px] px-3 py-2 font-mono-num"
              style={{ backgroundColor: "var(--muted)", color: "var(--fg)", border: "1px solid var(--border)" }}
            />
          </label>
          <label className="space-y-1">
            <span className="font-semibold">{t("settingsQuietEnd")}</span>
            <input
              type="text"
              value={quietEnd}
              onChange={(e) => setQuietEnd(e.target.value)}
              className="w-full rounded-[10px] px-3 py-2 font-mono-num"
              style={{ backgroundColor: "var(--muted)", color: "var(--fg)", border: "1px solid var(--border)" }}
            />
          </label>
          <label className="space-y-1">
            <span className="font-semibold">{t("settingsLanguage")}</span>
            <select
              value={locale}
              onChange={(e) => onLocaleChange(e.target.value as LocaleCode)}
              className="w-full rounded-[10px] px-3 py-2"
              style={{ backgroundColor: "var(--muted)", color: "var(--fg)", border: "1px solid var(--border)" }}
            >
              {LOCALES.map((loc) => (
                <option key={loc.code} value={loc.code}>
                  {loc.label}
                </option>
              ))}
            </select>
          </label>
          <label className="space-y-1">
            <span className="font-semibold">{t("settingsTheme")}</span>
            <select
              value={theme}
              onChange={(e) => onThemeChange(e.target.value === "dark" ? "dark" : "light")}
              className="w-full rounded-[10px] px-3 py-2"
              style={{ backgroundColor: "var(--muted)", color: "var(--fg)", border: "1px solid var(--border)" }}
            >
              <option value="light">{t("settingsLight")}</option>
              <option value="dark">{t("settingsDark")}</option>
            </select>
          </label>
        </div>

        <label className="flex items-center gap-2 text-xs cursor-pointer">
          <input
            type="checkbox"
            checked={autoPrune}
            onChange={(e) => setAutoPrune(e.target.checked)}
          />
          <span className="font-semibold">{t("settingsAutoPrune")}</span>
        </label>

        <div>
          <button
            type="button"
            className="btn-primary"
            onClick={() => onSaveConfig(capGb, quietStart, quietEnd, autoPrune)}
          >
            <Save size={14} aria-hidden="true" />
            {t("settingsSave")}
          </button>
        </div>
      </section>

      {/* Zero-interception env-setup */}
      <section className="surface-card enter-card p-6 space-y-3 text-xs">
        <div className="section-label flex items-center gap-2">
          <Terminal size={14} aria-hidden="true" />
          {t("settingsEnvTitle")}
        </div>
        {data.env_target_path && (
          <div className="font-mono-num" style={{ color: "var(--muted-fg)" }}>
            {data.env_target_path} · {data.env_setup_applied ? "APPLIED" : "NOT APPLIED"}
          </div>
        )}
        {data.env_diff_preview && (
          <pre className="surface-inner p-3 m-0 font-mono-num text-[11px] overflow-x-auto max-h-40">
            {data.env_diff_preview}
          </pre>
        )}
        <div className="flex gap-2">
          <button
            type="button"
            className="btn-secondary"
            disabled={data.env_setup_applied}
            onClick={() => setConfirmMode("env_apply")}
          >
            {t("settingsEnvApply")}
          </button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => setConfirmMode("env_revert")}
          >
            <RotateCcw size={13} aria-hidden="true" />
            {t("settingsEnvRevert")}
          </button>
        </div>
      </section>

      {/* Uninstall / Purge */}
      <section className="surface-card enter-card p-6 space-y-3 text-xs">
        <div className="section-label" style={{ color: "var(--danger)" }}>
          {t("settingsUninstallTitle")}
        </div>
        <label className="flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            checked={purgeStore}
            onChange={(e) => setPurgeStore(e.target.checked)}
          />
          <span>Also delete the content-addressed store directory</span>
        </label>
        <button type="button" className="btn-danger" onClick={() => setConfirmMode("uninstall")}>
          <Trash2 size={14} aria-hidden="true" />
          {t("settingsUninstallBtn")}
        </button>
      </section>

      <ConfirmModal
        open={confirmMode !== null}
        title={
          confirmMode === "env_apply"
            ? t("settingsEnvApply")
            : confirmMode === "env_revert"
              ? t("settingsEnvRevert")
              : t("settingsUninstallBtn")
        }
        description={
          confirmMode === "env_apply"
            ? `This writes managed cache env vars (no PATH shims) to:\n${data.env_target_path ?? ""}`
            : confirmMode === "env_revert"
              ? "This restores your shell profile to the exact bytes captured before env-setup."
              : `This reverts shell env edits, removes autostart, deletes config.toml${purgeStore ? ", AND deletes the CAS store" : ""}, and shuts down the daemon.`
        }
        requiredPhrase={confirmMode === "uninstall" ? "UNINSTALL" : "APPLY"}
        confirmLabel={t("confirmAction")}
        cancelLabel={t("confirmCancel")}
        typeHint={t("confirmTypeHint")}
        closeLabel={t("close")}
        danger={confirmMode === "uninstall"}
        onCancel={() => setConfirmMode(null)}
        onConfirm={() => {
          if (confirmMode === "env_apply") onApplyEnv();
          if (confirmMode === "env_revert") onRevertEnv();
          if (confirmMode === "uninstall") onUninstall(purgeStore);
          setConfirmMode(null);
        }}
      />
    </div>
  );
}
