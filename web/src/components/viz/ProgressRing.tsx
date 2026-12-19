import { cn } from "@/lib/utils";
import { arcPath } from "./Donut";

/** Completion ring (e.g. 3 of 4 setup steps). */
export function ProgressRing({
  value,
  max,
  size = 44,
  thickness = 4,
  label,
  showValue = true,
  className,
}: {
  value: number;
  max: number;
  size?: number;
  thickness?: number;
  label: string;
  /** Print `value/max` in the middle (off when the number is already shown next to the ring). */
  showValue?: boolean;
  className?: string;
}) {
  const r = (size - thickness) / 2;
  const c = size / 2;
  const frac = max > 0 ? Math.min(1, Math.max(0, value / max)) : 0;
  const done = frac >= 1;
  return (
    <svg
      role="img"
      aria-label={label}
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
      {frac > 0 &&
        (done ? (
          <circle
            cx={c}
            cy={c}
            r={r}
            fill="none"
            stroke="currentColor"
            strokeWidth={thickness}
            className="text-state-ok"
          />
        ) : (
          <path
            d={arcPath(c, c, r, 0, frac)}
            fill="none"
            stroke="currentColor"
            strokeWidth={thickness}
            strokeLinecap="round"
            className="text-primary dark:text-link"
          />
        ))}
      {showValue ? (
        <text
          x={c}
          y={c}
          textAnchor="middle"
          dominantBaseline="central"
          className="fill-foreground text-[0.6875rem] font-semibold tabular-nums"
        >
          {value}/{max}
        </text>
      ) : null}
    </svg>
  );
}
