export interface SpaceAccounting {
  apparent_bytes: number;
  allocated_bytes: number;
  unique_inode_bytes: number;
  file_count: number;
  unique_inode_count: number;
  hardlinked_duplicates: number;
}

export interface GuiHealthCheckDto {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
}

export interface GuiProjectBarDto {
  name: string;
  root_path: string;
  ecosystem: string;
  allocated_bytes: number;
  apparent_bytes: number;
  unique_inode_bytes: number;
}

export interface GuiPruneOutcomesDto {
  active: number;
  idle_14d: number;
  hibernated: number;
  cloud_synced: number;
  no_lockfile: number;
  excluded: number;
}

export interface GuiOverviewDto {
  index_initialized: boolean;
  scan_count: number;
  project_count: number;
  ecosystems: Record<string, number>;
  node_modules_space: SpaceAccounting;
  venv_space: SpaceAccounting;
  reclaimable_allocated_bytes: number;
  already_shared_paths: number;
  store_backed_projects: number;
  store_allocated_bytes: number;
  store_exists: boolean;
  untracked_count: number;
  duplicate_count: number;
  unresolved_preconditions: number;
  health_checks_passed: number;
  health_checks_total: number;
  health_checks: GuiHealthCheckDto[];
  space_by_project: GuiProjectBarDto[];
  prune_outcomes: GuiPruneOutcomesDto;
  daemon_running: boolean;
  daemon_pid: number | null;
  daemon_active_job: string | null;
  store_root: string;
  last_scan_ts: number | null;
  warnings: string[];
}

export interface GuiDedupeRowDto {
  project_root: string;
  project_name: string;
  package_manager: string | null;
  files_candidate: number;
  reclaimable_allocated_bytes: number;
  status: string;
  skip_reason: string | null;
  requires_yes_confirmation: boolean;
  apply_run_number: number;
  strategy: string;
}

export interface GuiSkipGroupDto {
  reason: string;
  count: number;
}

export interface GuiDedupePreviewDto {
  total_rows: number;
  offset: number;
  limit: number;
  rows: GuiDedupeRowDto[];
  skip_groups: GuiSkipGroupDto[];
  total_reclaimable_allocated_bytes: number;
  total_candidate_files: number;
  last_undo_token: string | null;
}

export interface GuiPruneRowDto {
  project_root: string;
  project_name: string;
  ecosystem: string;
  status_badge: string;
  idle_days: number;
  allocated_bytes: number;
  eligible_dirs: string[];
  eligible_allocated_bytes: number;
  skip_reason: string | null;
  has_manifest: boolean;
  hibernated: boolean;
  can_wake: boolean;
  can_prune: boolean;
}

export interface GuiPrunePageDto {
  total_rows: number;
  offset: number;
  limit: number;
  rows: GuiPruneRowDto[];
  outcomes: GuiPruneOutcomesDto;
  auto_prune_enabled: boolean;
  last_undo_token: string | null;
}

export interface CacheCategoryEntry {
  category: string;
  path: string;
  exists: boolean;
  apparent_bytes: number;
  allocated_bytes: number;
  unique_inode_bytes: number;
  file_count: number;
  open_handle_pids: number[];
  warning: string | null;
  swept: boolean;
  skip_reason: string | null;
}

export interface CacheSweepReportDto {
  dry_run: boolean;
  categories: CacheCategoryEntry[];
  total_allocated_bytes: number;
  total_reclaimed_allocated_bytes: number;
}

export interface GitRemoteInfo {
  name: string;
  sanitized_url: string;
  host: string | null;
  owner: string | null;
  repo: string | null;
}

export interface RepoEntry {
  root_path: string;
  is_worktree: boolean;
  root_commit_sha: string | null;
  remotes: GitRemoteInfo[];
  package_manager: string | null;
  already_store_backed: boolean;
}

export interface UntrackedSignals {
  source_file_count: number;
  source_score: number;
  newest_edit_unix: number;
  newest_edit_age_days: number | null;
  recency_score: number;
  env_files: string[];
  env_score: number;
  lockfile: string | null;
  lockfile_score: number;
  signals_present: number;
}

export interface UntrackedProjectEntry {
  root_path: string;
  risk_score: number;
  allocated_bytes: number;
  signals: UntrackedSignals;
}

export interface GuiGithubAccountGroupDto {
  account_label: string;
  host: string;
  repos: RepoEntry[];
}

export interface GuiGitHubReportDto {
  accounts: GuiGithubAccountGroupDto[];
  untracked: UntrackedProjectEntry[];
  total_repos: number;
  total_untracked: number;
}

export interface GuiTrackPushPreviewDto {
  dir: string;
  account: string;
  repo_name: string;
  visibility: string;
  branch: string;
  is_existing_git: boolean;
  existing_remote: string | null;
  nested_inside_repo: string | null;
  tracked_by_different_account: boolean;
  files_preview: string[];
  diffstat: string;
  secret_findings_count: number;
  critical_count: number;
  high_count: number;
  low_count: number;
  finding_summaries: string[];
  confirmation_prompt: string;
  blockers: string[];
}

export interface PortListenerEntry {
  protocol: string;
  local_ip: string;
  port: number;
  exposure: "loopback" | "wildcard_exposed" | "interface";
  pid: number;
  process_name: string;
  exe_path: string | null;
  cmdline: string;
  cwd: string | null;
  project_root: string | null;
  start_time: number;
  age_secs: number;
  approx_ram_bytes: number;
  score: number;
  signals: string[];
  disposition:
    | { kind: "dev_server" }
    | { kind: "non_dev_listener"; score: number }
    | { kind: "proxy_forwarded"; message: string };
}

export interface PortsReportDto {
  dev_servers: PortListenerEntry[];
  other_listeners: PortListenerEntry[];
  proxy_forwarded: PortListenerEntry[];
  excluded_count: number;
  ram_note: string;
}

export interface GuiSettingsDto {
  config_path: string;
  data_dir: string;
  store_root: string;
  store_size_cap_gb: number;
  store_allocated_bytes: number;
  gc_after_days: number;
  quiet_start: string;
  quiet_end: string;
  auto_prune_enabled: boolean;
  notify_after_days: number;
  prune_after_days: number;
  env_setup_applied: boolean;
  env_diff_preview: string;
  env_target_path: string | null;
  warning: string | null;
}

export interface GuiProgressEventDto {
  phase: string;
  current: number;
  total: number;
  bytes: number;
  eta_secs: number | null;
  message: string;
}

export interface GuiActionResultDto {
  ok: boolean;
  kind: string;
  summary: string;
  undo_token: string | null;
  warnings: string[];
}

export type ViewId =
  | "overview"
  | "dedupe"
  | "prune"
  | "caches"
  | "github"
  | "ports"
  | "settings";

export type LocaleCode = "en" | "zh-CN" | "hi" | "es" | "pt-BR";
export type ThemeMode = "light" | "dark";
