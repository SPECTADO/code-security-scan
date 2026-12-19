import { cn } from "@/lib/utils";

export interface DayBar {
  /** Short label for the tooltip and the text alternative (e.g. "19 Dec"). */
  label: string;
  total: number;
  /** Part of `total` drawn in the error colour (failed or denied), at the foot of the bar. */
  highlighted?: number;
}

/**
 * Small per-day bar chart in SVG. Each bar has a `<title>` (hover) and the whole chart has a
 * text alternative listing every day, so the counts are never conveyed by the drawing alone.
 */
export function DayBars({
  bars,
  label,
  highlightLabel,
  height = 40,
  barWidth = 10,
  gap = 4,
  className,
}: {
  bars: DayBar[];
  label: string;
  /** Names the highlighted part in the tooltip and the text alternative (e.g. "failed"). */
  highlightLabel?: string;
  height?: number;
  barWidth?: number;
  gap?: number;
  className?: string;
}) {
  const max = Math.max(1, ...bars.map((b) => b.total));
  const width = Math.max(1, bars.length * (barWidth + gap) - gap);
  const scale = (v: number) => (v / max) * (height - 2);
  const text = (b: DayBar) =>
    highlightLabel && b.highlighted
      ? `${b.label}: ${b.total} (${highlightLabel} ${b.highlighted})`
      : `${b.label}: ${b.total}`;
  const alt = `${label}. ${bars.map(text).join(", ")}`;
  return (
    <svg
      role="img"
      aria-label={alt}
      viewBox={`0 0 ${width} ${height}`}
      width={width}
      height={height}
      className={cn("shrink-0 overflow-visible", className)}
    >
      {bars.map((b, i) => {
        const x = i * (barWidth + gap);
        const h = b.total > 0 ? Math.max(2, scale(b.total)) : 0;
        const hh = b.highlighted ? Math.min(h, Math.max(2, scale(b.highlighted))) : 0;
        return (
          // biome-ignore lint/suspicious/noArrayIndexKey: bars are positional (one per day)
          <g key={i}>
            <title>{text(b)}</title>
            <rect x={x} y={height - 2} width={barWidth} height={2} rx={1} className="fill-border" />
            {h > 0 ? (
              <rect
                x={x}
                y={height - h}
                width={barWidth}
                height={h}
                rx={2}
                // Neutral volume; colour is reserved for the state (failures).
                className="fill-muted-foreground/35"
              />
            ) : null}
            {hh > 0 ? (
              <rect
                x={x}
                y={height - hh}
                width={barWidth}
                height={hh}
                rx={2}
                className="fill-state-error"
              />
            ) : null}
          </g>
        );
      })}
    </svg>
  );
}
