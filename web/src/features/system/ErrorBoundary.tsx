import { RotateCwIcon, TriangleAlertIcon } from "lucide-react";
import { Component, type ErrorInfo, type ReactNode } from "react";
import { BrandMark } from "@/components/layout/Brand";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { useI18n } from "@/i18n";
import { isChunkLoadError } from "./chunkError";

interface BoundaryProps {
  children: ReactNode;
  /** Changing it clears a caught error (e.g. the pathname: navigating away recovers). */
  resetKey?: string;
  fallback: (error: unknown, reset: () => void) => ReactNode;
}

interface BoundaryState {
  error: unknown;
  key: string | undefined;
}

class Boundary extends Component<BoundaryProps, BoundaryState> {
  override state: BoundaryState = { error: null, key: this.props.resetKey };

  static getDerivedStateFromError(error: unknown): Partial<BoundaryState> {
    return { error: error ?? new Error("unknown") };
  }

  static getDerivedStateFromProps(props: BoundaryProps, state: BoundaryState) {
    return props.resetKey !== state.key ? { error: null, key: props.resetKey } : null;
  }

  override componentDidCatch(_error: unknown, _info: ErrorInfo): void {
    // Deliberately nothing: no error reporting service, and no logging of state that could hold
    // user data. React itself reports the error in development.
  }

  reset = () => this.setState({ error: null });

  override render() {
    return this.state.error
      ? this.props.fallback(this.state.error, this.reset)
      : this.props.children;
  }
}

function Details({ error }: { error: unknown }) {
  const { t } = useI18n();
  if (!(error instanceof Error)) return null;
  return (
    <details className="mt-4 w-full max-w-md text-left">
      <summary className="cursor-pointer text-center text-xs text-subtle-foreground hover:text-muted-foreground">
        {t("apperror.details")}
      </summary>
      <pre className="mt-2 max-h-40 overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-[0.6875rem] whitespace-pre-wrap break-words text-muted-foreground">
        {error.name}: {error.message}
      </pre>
    </details>
  );
}

function Fallback({
  error,
  reset,
  variant,
}: {
  error: unknown;
  reset: () => void;
  variant: "page" | "panel";
}) {
  const { t } = useI18n();
  const chunk = isChunkLoadError(error);
  const body = (
    <div className="flex flex-col items-center px-6 py-12 text-center" role="alert">
      {variant === "page" ? <BrandMark className="mb-6 size-9" /> : null}
      <span className="mb-4 flex size-11 items-center justify-center rounded-xl border border-state-warn/30 bg-state-warn/10">
        <TriangleAlertIcon className="size-5 text-state-warn" aria-hidden="true" />
      </span>
      <h1 className="text-[0.9375rem] font-semibold">
        {chunk ? t("apperror.update_title") : t("apperror.title")}
      </h1>
      <p className="mt-1.5 max-w-sm text-sm text-muted-foreground">
        {chunk ? t("apperror.update_text") : t("apperror.text")}
      </p>
      <div className="mt-5 flex flex-wrap items-center justify-center gap-2">
        {chunk ? null : (
          <Button variant="secondary" onClick={reset}>
            {t("common.retry")}
          </Button>
        )}
        <Button onClick={() => window.location.reload()}>
          <RotateCwIcon /> {t("apperror.reload")}
        </Button>
        {variant === "panel" ? (
          // A full navigation on purpose: it also recovers a broken app state.
          <Button asChild variant="ghost">
            <a href="/projects">{t("notfound.home")}</a>
          </Button>
        ) : null}
      </div>
      {chunk ? null : <Details error={error} />}
    </div>
  );
  if (variant === "page") {
    return <div className="flex min-h-dvh items-center justify-center bg-background">{body}</div>;
  }
  return <Card>{body}</Card>;
}

/**
 * Catches render errors. `panel` sits around the routed page inside the app shell (the shell and
 * navigation keep working; navigating clears the error); `page` is the last resort around
 * everything.
 */
export function ErrorBoundary({
  children,
  variant,
  resetKey,
}: {
  children: ReactNode;
  variant: "page" | "panel";
  resetKey?: string;
}) {
  return (
    <Boundary
      resetKey={resetKey}
      fallback={(error, reset) => <Fallback error={error} reset={reset} variant={variant} />}
    >
      {children}
    </Boundary>
  );
}
