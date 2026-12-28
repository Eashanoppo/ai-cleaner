import type { GuiProjectBarDto, GuiPruneOutcomesDto } from "../types";
import { formatBytes } from "../format";

export function SpaceByProjectBars({
  items,
  emptyLabel,
}: {
  items: GuiProjectBarDto[];
  emptyLabel: string;
}) {
  if (items.length === 0) {
    return (
      <div className="py-10 text-center text-sm" style={{ color: "var(--muted-fg)" }}>
        {emptyLabel}
      </div>
    );
  }
  const maxVal = Math.max(...items.map((i) => i.allocated_bytes), 1);

  return (
    <div className="space-y-3">
      {items.map((item) => {
        const pct = Math.max((item.allocated_bytes / maxVal) * 100, item.allocated_bytes > 0 ? 3 : 0);
        return (
          <div key={item.root_path} className="space-y-1">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-semibold truncate" title={item.root_path}>
                {item.name}
                <span className="ml-2 font-normal" style={{ color: "var(--muted-fg)" }}>
                  {item.ecosystem}
                </span>
              </span>
              <span className="font-mono-num shrink-0">{formatBytes(item.allocated_bytes)}</span>
            </div>
            <div
              className="h-2.5 w-full overflow-hidden rounded-full"
              style={{ backgroundColor: "var(--muted)" }}
            >
              <div
                className="h-full rounded-full"
                style={{
                  width: `${pct}%`,
                  background: "linear-gradient(90deg, var(--lavender-active), var(--sage-deep))",
                }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

const SEGMENTS: { key: keyof GuiPruneOutcomesDto; label: string; color: string }[] = [
  { key: "active", label: "Active", color: "var(--sage-deep)" },
  { key: "idle_14d", label: "14d Idle", color: "var(--lavender-active)" },
  { key: "hibernated", label: "Hibernated", color: "var(--lavender)" },
  { key: "cloud_synced", label: "Cloud-Synced", color: "#5b8def" },
  { key: "no_lockfile", label: "No Lockfile", color: "var(--warn)" },
  { key: "excluded", label: "Excluded", color: "var(--muted-fg)" },
];

export function PruneOutcomesDonut({
  outcomes,
  emptyLabel,
}: {
  outcomes: GuiPruneOutcomesDto;
  emptyLabel: string;
}) {
  const total =
    outcomes.active +
    outcomes.idle_14d +
    outcomes.hibernated +
    outcomes.cloud_synced +
    outcomes.no_lockfile +
    outcomes.excluded;

  if (total === 0) {
    return (
      <div className="py-10 text-center text-sm" style={{ color: "var(--muted-fg)" }}>
        {emptyLabel}
      </div>
    );
  }

  const r = 56;
  const circ = 2 * Math.PI * r;
  let offsetAcc = 0;

  return (
    <div className="flex flex-wrap items-center gap-6 justify-center sm:justify-start">
      <svg width="144" height="144" viewBox="0 0 144 144" role="img" aria-label="Prune outcomes donut">
        <circle
          cx="72"
          cy="72"
          r={r}
          fill="none"
          stroke="var(--muted)"
          strokeWidth="18"
        />
        {SEGMENTS.map((seg) => {
          const count = outcomes[seg.key];
          if (count <= 0) return null;
          const dash = (count / total) * circ;
          const curOffset = offsetAcc;
          offsetAcc += dash;
          return (
            <circle
              key={seg.key}
              cx="72"
              cy="72"
              r={r}
              fill="none"
              stroke={seg.color}
              strokeWidth="18"
              strokeDasharray={`${dash} ${circ - dash}`}
              strokeDashoffset={-curOffset}
              transform="rotate(-90 72 72)"
            />
          );
        })}
        <text
          x="72"
          y="70"
          textAnchor="middle"
          className="font-mono-num"
          fill="var(--fg)"
          fontSize="24"
          fontWeight="600"
        >
          {total}
        </text>
        <text x="72" y="88" textAnchor="middle" fill="var(--muted-fg)" fontSize="11">
          total
        </text>
      </svg>

      <div className="grid grid-cols-2 gap-x-5 gap-y-2 text-xs">
        {SEGMENTS.map((seg) => (
          <div key={seg.key} className="flex items-center gap-2">
            <span
              className="inline-block h-2.5 w-2.5 rounded-full shrink-0"
              style={{ backgroundColor: seg.color }}
            />
            <span style={{ color: "var(--muted-fg)" }}>{seg.label}</span>
            <span className="font-mono-num font-semibold ml-auto">{outcomes[seg.key]}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
