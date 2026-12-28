import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  CacheSweepReportDto,
  GuiActionResultDto,
  GuiDedupePreviewDto,
  GuiGitHubReportDto,
  GuiOverviewDto,
  GuiProgressEventDto,
  GuiPrunePageDto,
  GuiSettingsDto,
  GuiTrackPushPreviewDto,
  PortsReportDto,
} from "./types";

export const api = {
  getOverview: () => invoke<GuiOverviewDto>("get_overview"),
  getDedupePreview: (search: string, offset: number, limit: number) =>
    invoke<GuiDedupePreviewDto>("get_dedupe_preview", { search, offset, limit }),
  getPrunePage: (search: string, offset: number, limit: number) =>
    invoke<GuiPrunePageDto>("get_prune_page", { search, offset, limit }),
  getCaches: () => invoke<CacheSweepReportDto>("get_caches"),
  getGitHubReport: () => invoke<GuiGitHubReportDto>("get_github_report"),
  previewTrackPush: (
    dir: string,
    account: string,
    repoName: string,
    visibility: "private" | "public",
    branch: string
  ) =>
    invoke<GuiTrackPushPreviewDto>("preview_track_push", {
      dir,
      account,
      repoName,
      visibility,
      branch,
    }),
  getPorts: () => invoke<PortsReportDto>("get_ports"),
  getSettings: () => invoke<GuiSettingsDto>("get_settings"),

  startScan: (path?: string) =>
    invoke<GuiActionResultDto>("start_scan", { path: path ?? null }),
  applyDedupe: (projectRoot: string, confirmedYes: boolean) =>
    invoke<GuiActionResultDto>("apply_dedupe", { projectRoot, confirmedYes }),
  applyPrune: (projectRoot: string, confirmedYes: boolean) =>
    invoke<GuiActionResultDto>("apply_prune", { projectRoot, confirmedYes }),
  wakeProject: (projectRoot: string) =>
    invoke<GuiActionResultDto>("wake_project", { projectRoot }),
  undoBatch: (batchId?: string) =>
    invoke<GuiActionResultDto>("undo_batch", { batchId: batchId ?? null }),
  sweepCacheCategories: (categories: string[], confirmedYes: boolean) =>
    invoke<GuiActionResultDto>("sweep_cache_categories", { categories, confirmedYes }),
  applyEnvSetup: (confirmedYes: boolean) =>
    invoke<GuiActionResultDto>("apply_env_setup", { confirmedYes }),
  revertEnvSetup: (confirmedYes: boolean) =>
    invoke<GuiActionResultDto>("revert_env_setup", { confirmedYes }),
  saveSettings: (
    storeSizeCapGb: number,
    quietStart: string,
    quietEnd: string,
    autoPruneEnabled: boolean
  ) =>
    invoke<GuiActionResultDto>("save_settings", {
      storeSizeCapGb,
      quietStart,
      quietEnd,
      autoPruneEnabled,
    }),
  stopPortProcess: (
    port: number,
    expectedPid: number,
    expectedStartTime: number | null,
    expectedCmdline: string,
    confirmedYes: boolean
  ) =>
    invoke<GuiActionResultDto>("stop_port_process", {
      port,
      expectedPid,
      expectedStartTime,
      expectedCmdline,
      confirmedYes,
    }),
  uninstallPurge: (purgeStore: boolean, confirmedYes: boolean) =>
    invoke<GuiActionResultDto>("uninstall_purge", { purgeStore, confirmedYes }),

  onProgress: (cb: (ev: GuiProgressEventDto) => void): Promise<UnlistenFn> =>
    listen<GuiProgressEventDto>("progress", (e) => cb(e.payload)),
};
