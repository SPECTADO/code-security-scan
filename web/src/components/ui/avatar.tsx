import { cn, hueFor, initials } from "@/lib/utils";

// React applies `style` through the CSSOM, which a `style-src` CSP does not block.
export function Avatar({
  name,
  seed,
  className,
}: {
  name: string;
  seed?: string;
  className?: string;
}) {
  const hue = hueFor(seed ?? name);
  return (
    <span
      aria-hidden="true"
      className={cn(
        "inline-flex size-8 shrink-0 items-center justify-center rounded-full text-[0.6875rem] font-semibold tracking-wide text-white ring-1 ring-black/5 select-none dark:ring-white/10",
        className,
      )}
      style={{ backgroundColor: `hsl(${hue} 42% 47%)` }}
    >
      {initials(name)}
    </span>
  );
}
