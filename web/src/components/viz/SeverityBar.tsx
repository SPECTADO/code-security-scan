import { useId } from "react";
import { cn } from "@/lib/utils";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const severityClass: Record<Severity, string> = {
  critical: "text-sev-critical",
  high: "text-sev-high",
  medium: "text-sev-medium",
  low: "text-sev-low",
  info: "text-sev-info",
};

export const severityBg: Record<Severity, string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
  info: "bg-sev-info",
};

/** Stacked horizontal bar of finding counts per severity (generated SVG, with a text alternative). */
export function SeverityBar({
  counts,
  labels,
  height = 8,
  className,
}: {
  counts: Partial<Record<Severity, number>>;
  labels: Record<Severity, string>;
  height?: number;
  className?: string;
}) {
  const total = SEVERITIES.reduce((s, k) => s + (counts[k] ?? 0), 0);
  const desc = SEVERITIES.map((k) => `${labels[k]}: ${counts[k] ?? 0}`).join(", ");
  const clipId = useId();
  const bars = SEVERITIES.reduce<{ k: Severity; x: number; w: number }[]>((out, k) => {
    const prev = out[out.length - 1];
    out.push({
      k,
      x: prev ? prev.x + prev.w : 0,
      w: total > 0 ? ((counts[k] ?? 0) / total) * 100 : 0,
    });
    return out;
  }, []);
  return (
    <svg
      role="img"
      aria-label={desc}
      viewBox={`0 0 100 ${height}`}
      preserveAspectRatio="none"
      className={cn("w-full", className)}
      height={height}
    >
      <rect x="0" y="0" width="100" height={height} rx={height / 2} className="fill-muted" />
      {total > 0 && (
        <g>
          <clipPath id={clipId}>
            <rect x="0" y="0" width="100" height={height} rx={height / 2} />
          </clipPath>
          <g clipPath={`url(#${clipId})`}>
            {bars.map(({ k, x, w }) =>
              w > 0 ? (
                <rect
                  key={k}
                  x={x}
                  y="0"
                  width={w}
                  height={height}
                  fill="currentColor"
                  className={severityClass[k]}
                />
              ) : null,
            )}
          </g>
        </g>
      )}
    </svg>
  );
}
