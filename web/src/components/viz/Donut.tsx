import { cn } from "@/lib/utils";

export interface DonutSegment {
  label: string;
  value: number;
  /** A Tailwind text colour class; the arc uses `currentColor`. */
  className: string;
}

/** Arc path data for a ring segment, angles in turns (0..1, clockwise from 12 o'clock). */
export function arcPath(cx: number, cy: number, r: number, start: number, end: number): string {
  const a0 = 2 * Math.PI * start - Math.PI / 2;
  const a1 = 2 * Math.PI * end - Math.PI / 2;
  const x0 = cx + r * Math.cos(a0);
  const y0 = cy + r * Math.sin(a0);
  const x1 = cx + r * Math.cos(a1);
  const y1 = cy + r * Math.sin(a1);
  const large = end - start > 0.5 ? 1 : 0;
  return `M ${x0.toFixed(3)} ${y0.toFixed(3)} A ${r} ${r} 0 ${large} 1 ${x1.toFixed(3)} ${y1.toFixed(3)}`;
}

/** Small SVG donut with a text alternative. Segments with value 0 are skipped. */
export function Donut({
  segments,
  size = 56,
  thickness = 7,
  label,
  center,
  className,
}: {
  segments: DonutSegment[];
  size?: number;
  thickness?: number;
  label: string;
  center?: string;
  className?: string;
}) {
  const total = segments.reduce((s, x) => s + Math.max(0, x.value), 0);
  const r = (size - thickness) / 2;
  const c = size / 2;
  const gap = total > 0 && segments.filter((s) => s.value > 0).length > 1 ? 0.012 : 0;
  let acc = 0;
  const desc = segments.map((s) => `${s.label}: ${s.value}`).join(", ");
  return (
    <svg
      role="img"
      aria-label={`${label}. ${desc}`}
      viewBox={`0 0 ${size} ${size}`}
      width={size}
      height={size}
      className={cn("shrink-0", className)}
    >
      <circle
        cx={c}
        cy={c}
        r={r}
        fill="none"
        stroke="currentColor"
        strokeWidth={thickness}
        className="text-muted"
      />
      {total > 0 &&
        segments.map((s) => {
          if (s.value <= 0) return null;
          const start = acc / total;
          acc += s.value;
          const end = acc / total;
          if (end - start >= 0.9999) {
            return (
              <circle
                key={s.label}
                cx={c}
                cy={c}
                r={r}
                fill="none"
                stroke="currentColor"
                strokeWidth={thickness}
                className={s.className}
              />
            );
          }
          return (
            <path
              key={s.label}
              d={arcPath(c, c, r, start + gap / 2, end - gap / 2)}
              fill="none"
              stroke="currentColor"
              strokeWidth={thickness}
              strokeLinecap="butt"
              className={s.className}
            />
          );
        })}
      {center ? (
        <text
          x={c}
          y={c}
          textAnchor="middle"
          dominantBaseline="central"
          className="fill-foreground text-[0.8125rem] font-semibold tabular-nums"
        >
          {center}
        </text>
      ) : null}
    </svg>
  );
}
