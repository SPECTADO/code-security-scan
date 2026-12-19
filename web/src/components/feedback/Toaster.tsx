import { AlertCircleIcon, CheckCircle2Icon, XIcon } from "lucide-react";
import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useMemo,
  useRef,
  useState,
} from "react";
import { cn } from "@/lib/utils";

type Tone = "success" | "error";
interface Toast {
  id: number;
  tone: Tone;
  text: string;
}

const ToastContext = createContext<((text: string, tone?: Tone) => void) | null>(null);

export function ToastProvider({
  children,
  closeLabel,
}: {
  children: ReactNode;
  closeLabel: string;
}) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const seq = useRef(0);
  const dismiss = useCallback((id: number) => setToasts((ts) => ts.filter((x) => x.id !== id)), []);
  const push = useCallback(
    (text: string, tone: Tone = "success") => {
      const id = ++seq.current;
      setToasts((ts) => [...ts.slice(-2), { id, tone, text }]);
      setTimeout(() => dismiss(id), tone === "error" ? 7000 : 4000);
    },
    [dismiss],
  );
  const value = useMemo(() => push, [push]);
  return (
    <ToastContext.Provider value={value}>
      {children}
      {/* Phones: at the top, so a toast never covers the action buttons of a bottom sheet.
          From `sm`: bottom right. */}
      <div
        aria-live="polite"
        data-testid="toaster"
        className="pointer-events-none fixed inset-x-0 top-0 z-[60] flex flex-col items-center gap-2 p-4 pt-[max(1rem,env(safe-area-inset-top))] sm:top-auto sm:bottom-0 sm:items-end sm:pt-4 sm:pb-[max(1rem,env(safe-area-inset-bottom))]"
      >
        {toasts.map((x) => (
          <div
            key={x.id}
            role={x.tone === "error" ? "alert" : "status"}
            className={cn(
              "pointer-events-auto flex w-full max-w-sm animate-in items-start gap-2.5 rounded-lg border border-border bg-popover px-3.5 py-3 text-sm text-popover-foreground shadow-lg",
            )}
          >
            {x.tone === "success" ? (
              <CheckCircle2Icon
                className="mt-0.5 size-4 shrink-0 text-state-ok"
                aria-hidden="true"
              />
            ) : (
              <AlertCircleIcon
                className="mt-0.5 size-4 shrink-0 text-state-error"
                aria-hidden="true"
              />
            )}
            <span className="min-w-0 flex-1">{x.text}</span>
            <button
              type="button"
              onClick={() => dismiss(x.id)}
              aria-label={closeLabel}
              className="-mr-1 inline-flex size-6 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground"
            >
              <XIcon className="size-3.5" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  const v = useContext(ToastContext);
  if (!v) throw new Error("useToast outside ToastProvider");
  return v;
}
