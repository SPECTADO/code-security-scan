import { EyeIcon, EyeOffIcon } from "lucide-react";
import { type ComponentProps, type ReactNode, useState } from "react";
import { cn } from "@/lib/utils";
import { Input } from "./input";
import { Label } from "./label";

// A labelled form field: <label for> + control + help or error text, wired with aria attributes.
export function Field({
  id,
  label,
  help,
  error,
  optionalLabel,
  trailing,
  children,
  className,
}: {
  id: string;
  label: ReactNode;
  help?: ReactNode;
  error?: string | undefined;
  optionalLabel?: string;
  trailing?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <div className="flex min-h-4 items-center justify-between gap-2">
        <Label htmlFor={id}>
          {label}
          {optionalLabel ? (
            <span className="ml-1.5 font-normal text-subtle-foreground">({optionalLabel})</span>
          ) : null}
        </Label>
        {trailing}
      </div>
      {children}
      {error ? (
        <p id={`${id}-error`} className="text-[0.8125rem] text-destructive" role="alert">
          {error}
        </p>
      ) : help ? (
        <p id={`${id}-help`} className="text-[0.8125rem] text-muted-foreground">
          {help}
        </p>
      ) : null}
    </div>
  );
}

export function describedBy(id: string, error?: string, help?: unknown): string | undefined {
  if (error) return `${id}-error`;
  if (help) return `${id}-help`;
  return undefined;
}

/** A real password <input> with a show/hide toggle that never replaces the element. */
export function PasswordInput({
  showLabel,
  hideLabel,
  className,
  ...props
}: Omit<ComponentProps<"input">, "type"> & { showLabel: string; hideLabel: string }) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="relative">
      <Input {...props} type={visible ? "text" : "password"} className={cn("pr-10", className)} />
      <button
        type="button"
        onClick={() => setVisible((v) => !v)}
        aria-label={visible ? hideLabel : showLabel}
        aria-pressed={visible}
        className="absolute top-1/2 right-1 inline-flex size-8 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
      >
        {visible ? <EyeOffIcon className="size-4" /> : <EyeIcon className="size-4" />}
      </button>
    </div>
  );
}
