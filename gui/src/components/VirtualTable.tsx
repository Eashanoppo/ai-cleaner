import { useRef, type ReactNode } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";

interface VirtualTableProps<T> {
  rows: T[];
  rowHeight?: number;
  maxHeight?: number;
  header: ReactNode;
  renderRow: (item: T, index: number) => ReactNode;
  getKey: (item: T, index: number) => string;
  emptyState: ReactNode;
}

export function VirtualTable<T>({
  rows,
  rowHeight = 52,
  maxHeight = 460,
  header,
  renderRow,
  getKey,
  emptyState,
}: VirtualTableProps<T>) {
  const scrollRef = useRef<HTMLDivElement>(null);

  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => rowHeight,
    overscan: 8,
  });

  if (rows.length === 0) {
    return <div className="py-12 px-6 text-center">{emptyState}</div>;
  }

  return (
    <div className="w-full">
      <div
        className="border-b px-4 py-2.5 text-[11px] font-bold uppercase tracking-[0.12em]"
        style={{ borderColor: "var(--border)", color: "var(--muted-fg)" }}
      >
        {header}
      </div>
      <div
        ref={scrollRef}
        style={{ maxHeight, overflowY: "auto", position: "relative" }}
        role="region"
        tabIndex={0}
      >
        <div
          style={{
            height: `${virtualizer.getTotalSize()}px`,
            width: "100%",
            position: "relative",
          }}
        >
          {virtualizer.getVirtualItems().map((vItem) => {
            const item = rows[vItem.index];
            return (
              <div
                key={getKey(item, vItem.index)}
                data-index={vItem.index}
                style={{
                  position: "absolute",
                  top: 0,
                  left: 0,
                  width: "100%",
                  height: `${vItem.size}px`,
                  transform: `translateY(${vItem.start}px)`,
                  borderBottom: "1px solid var(--border)",
                }}
                className="px-4 flex items-center"
              >
                {renderRow(item, vItem.index)}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
