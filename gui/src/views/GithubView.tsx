import { useState } from "react";
import { GitBranch, ShieldAlert, AlertTriangle } from "lucide-react";
import type { GuiGitHubReportDto, GuiTrackPushPreviewDto } from "../types";
import type { TranslationKeys } from "../i18n";
import { formatBytes } from "../format";
import { api } from "../api";

interface GithubViewProps {
  data: GuiGitHubReportDto | null;
  t: (k: TranslationKeys) => string;
}

export function GithubView({ data, t }: GithubViewProps) {
  const [dir, setDir] = useState("");
  const [account, setAccount] = useState("");
  const [repoName, setRepoName] = useState("");
  const [visibility, setVisibility] = useState<"private" | "public">("private");
  const [branch, setBranch] = useState("main");
  const [preview, setPreview] = useState<GuiTrackPushPreviewDto | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const runPreview = async () => {
    setErr(null);
    setPreview(null);
    setRunning(true);
    try {
      const res = await api.previewTrackPush(dir, account, repoName, visibility, branch);
      setPreview(res);
    } catch (e) {
      setErr(String(e));
    } finally {
      setRunning(false);
    }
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
      <div>
        <div className="eyebrow">{t("githubEyebrow")}</div>
        <h1 className="page-title mt-1">{t("githubTitle")}</h1>
        <p className="mt-1.5 text-sm m-0" style={{ color: "var(--muted-fg)" }}>
          {t("githubSubtitle")}
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Tracked accounts */}
        <section className="surface-card enter-card p-6 space-y-4">
          <div className="section-label">
            {t("githubAccounts")} ({data.total_repos})
          </div>
          {data.accounts.length === 0 ? (
            <div className="text-sm py-6" style={{ color: "var(--muted-fg)" }}>
              {t("githubEmptyRepos")}
            </div>
          ) : (
            data.accounts.map((acc) => (
              <div key={`${acc.host}/${acc.account_label}`} className="surface-inner p-3.5 space-y-2">
                <div className="flex items-center justify-between text-xs font-bold">
                  <span className="flex items-center gap-1.5">
                    <GitBranch size={13} aria-hidden="true" />
                    {acc.account_label}
                  </span>
                  <span className="font-mono-num" style={{ color: "var(--muted-fg)" }}>
                    {acc.host} · {acc.repos.length}
                  </span>
                </div>
                <ul className="m-0 p-0 list-none space-y-1">
                  {acc.repos.map((r) => (
                    <li key={r.root_path} className="text-xs flex items-center justify-between gap-2">
                      <span className="font-mono-num truncate" title={r.root_path}>
                        {r.root_path.split(/[\\/]/).pop()}
                      </span>
                      <span className="text-[11px] truncate" style={{ color: "var(--muted-fg)" }}>
                        {r.remotes[0]?.sanitized_url ?? "local only"}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            ))
          )}
        </section>

        {/* Untracked ranked by real 4-signal risk score */}
        <section className="surface-card enter-card p-6 space-y-3">
          <div className="section-label">
            {t("githubUntracked")} ({data.total_untracked})
          </div>
          {data.untracked.length === 0 ? (
            <div className="text-sm py-6" style={{ color: "var(--muted-fg)" }}>
              {t("githubEmptyUntracked")}
            </div>
          ) : (
            <div className="space-y-2">
              {data.untracked.map((u) => (
                <button
                  key={u.root_path}
                  type="button"
                  className="surface-inner w-full text-left p-3 hover-lift cursor-pointer"
                  onClick={() => {
                    setDir(u.root_path);
                    setRepoName(u.root_path.split(/[\\/]/).pop() ?? "");
                  }}
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-semibold truncate">{u.root_path.split(/[\\/]/).pop()}</span>
                    <span className="font-mono-num font-bold" style={{ color: "var(--lavender-active)" }}>
                      risk {u.risk_score.toFixed(2)}
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] font-mono-num" style={{ color: "var(--muted-fg)" }}>
                    {formatBytes(u.allocated_bytes)} · src {u.signals.source_file_count} · signals {u.signals.signals_present}/4
                    {u.signals.env_files.length > 0 ? " · .env" : ""}
                    {u.signals.lockfile ? ` · ${u.signals.lockfile}` : ""}
                  </div>
                </button>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Track & Push preflight wizard */}
      <section className="surface-card enter-card p-6 space-y-4">
        <div className="section-label flex items-center gap-2">
          <ShieldAlert size={14} aria-hidden="true" />
          {t("githubWizardTitle")}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
          <label className="space-y-1 lg:col-span-2">
            <span className="font-semibold">{t("githubDirLabel")}</span>
            <input
              type="text"
              value={dir}
              onChange={(e) => setDir(e.target.value)}
              className="w-full rounded-[10px] px-3 py-2 font-mono-num"
              style={{ backgroundColor: "var(--muted)", color: "var(--fg)", border: "1px solid var(--border)" }}
            />
          </label>
          <label className="space-y-1">
            <span className="font-semibold">{t("githubAccountLabel")}</span>
            <input
              type="text"
              value={account}
              onChange={(e) => setAccount(e.target.value)}
              className="w-full rounded-[10px] px-3 py-2 font-mono-num"
              style={{ backgroundColor: "var(--muted)", color: "var(--fg)", border: "1px solid var(--border)" }}
            />
          </label>
          <label className="space-y-1">
            <span className="font-semibold">{t("githubRepoLabel")}</span>
            <input
              type="text"
              value={repoName}
              onChange={(e) => setRepoName(e.target.value)}
              className="w-full rounded-[10px] px-3 py-2 font-mono-num"
              style={{ backgroundColor: "var(--muted)", color: "var(--fg)", border: "1px solid var(--border)" }}
            />
          </label>
          <label className="space-y-1">
            <span className="font-semibold">{t("githubVisibilityLabel")}</span>
            <select
              value={visibility}
              onChange={(e) => setVisibility(e.target.value === "public" ? "public" : "private")}
              className="w-full rounded-[10px] px-3 py-2"
              style={{ backgroundColor: "var(--muted)", color: "var(--fg)", border: "1px solid var(--border)" }}
            >
              <option value="private">{t("githubPrivate")}</option>
              <option value="public">{t("githubPublic")}</option>
            </select>
          </label>
        </div>

        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-xs">
            <span className="font-semibold">{t("githubBranchLabel")}</span>
            <input
              type="text"
              value={branch}
              onChange={(e) => setBranch(e.target.value)}
              className="rounded-[10px] px-2.5 py-1.5 w-28 font-mono-num"
              style={{ backgroundColor: "var(--muted)", color: "var(--fg)", border: "1px solid var(--border)" }}
            />
          </label>
          <button
            type="button"
            className="btn-primary"
            disabled={running || !dir.trim() || !account.trim() || !repoName.trim()}
            onClick={runPreview}
          >
            {t("githubPreviewBtn")}
          </button>
        </div>

        {err && (
          <div className="surface-inner p-3 text-xs" style={{ color: "var(--danger)", backgroundColor: "var(--danger-bg)" }}>
            {err}
          </div>
        )}

        {preview && (
          <div className="surface-inner p-4 space-y-3 text-xs">
            <div className="flex flex-wrap gap-3 font-mono-num">
              <span>Account: <strong>{preview.account}</strong></span>
              <span>Repo: <strong>{preview.repo_name}</strong></span>
              <span>Visibility: <strong>{preview.visibility}</strong></span>
              <span>Findings: <strong>{preview.secret_findings_count}</strong> (C:{preview.critical_count} H:{preview.high_count} L:{preview.low_count})</span>
            </div>

            {preview.blockers.length > 0 && (
              <div className="p-2.5 rounded-[10px]" style={{ backgroundColor: "var(--danger-bg)", color: "var(--danger)" }}>
                <div className="font-bold flex items-center gap-1.5">
                  <AlertTriangle size={13} aria-hidden="true" /> Blockers
                </div>
                {preview.blockers.map((b) => <div key={b}>{b}</div>)}
              </div>
            )}

            {preview.finding_summaries.length > 0 && (
              <div className="space-y-1">
                <div className="font-semibold">Secret Scan Findings (values redacted)</div>
                <pre className="m-0 font-mono-num text-[11px] overflow-x-auto">{preview.finding_summaries.join("\n")}</pre>
              </div>
            )}

            {preview.files_preview.length > 0 && (
              <div>
                <div className="font-semibold mb-1">Redacted File List ({preview.files_preview.length})</div>
                <pre className="m-0 font-mono-num text-[11px] max-h-40 overflow-y-auto">{preview.files_preview.join("\n")}</pre>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
