import { cn } from "@/lib/utils";

/** Points of a sparkline polyline scaled into a width x height box. */
export function sparklinePoints(values: number[], width: number, height: number, pad = 1): string {
  if (values.length === 0) return "";
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const step = values.length > 1 ? (width - 2 * pad) / (values.length - 1) : 0;
  return values
    .map(
      (v, i) =>
        `${(pad + i * step).toFixed(2)},${(height - pad - ((v - min) / span) * (height - 2 * pad)).toFixed(2)}`,
    )
    .join(" ");
}

export function Sparkline({
  values,
  label,
  width = 96,
  height = 28,
  className,
}: {
  values: number[];
  label: string;
  width?: number;
  height?: number;
  className?: string;
}) {
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${width} ${height}`}
      width={width}
      height={height}
      className={cn("text-primary", className)}
    >
      <polyline
        points={sparklinePoints(values, width, height)}
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinejoin="round"
        strokeLinecap="round"
      />
    </svg>
  );
}
