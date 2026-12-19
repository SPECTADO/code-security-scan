import { cn } from "@/lib/utils";

export function BrandMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" className={cn("size-7 shrink-0", className)}>
      <rect width="32" height="32" rx="8" className="fill-primary" />
      <path
        d="M16 6.5 8.5 9.4v6.1c0 4.7 3.2 8.7 7.5 10 4.3-1.3 7.5-5.3 7.5-10V9.4L16 6.5Z"
        fill="none"
        stroke="#fff"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path
        d="m12.6 15.8 2.4 2.4 4.5-4.6"
        fill="none"
        stroke="#fff"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function Brand({ collapsed = false, name }: { collapsed?: boolean; name: string }) {
  return (
    <span className="flex min-w-0 items-center gap-2.5">
      <BrandMark />
      {collapsed ? null : (
        <span className="truncate text-[0.9375rem] font-semibold tracking-tight text-foreground">
          {name}
        </span>
      )}
    </span>
  );
}
