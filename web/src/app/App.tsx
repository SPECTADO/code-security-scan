import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { CloudOffIcon, RotateCwIcon } from "lucide-react";
import { useState } from "react";
import { BrowserRouter } from "react-router";
import { Spinner } from "@/components/feedback/Spinner";
import { ToastProvider } from "@/components/feedback/Toaster";
import { BrandMark } from "@/components/layout/Brand";
import { Button } from "@/components/ui/button";
import { TooltipProvider } from "@/components/ui/tooltip";
import { ReauthProvider } from "@/features/auth/ReauthDialog";
import { ErrorBoundary } from "@/features/system/ErrorBoundary";
import { I18nProvider, useI18n } from "@/i18n";
import { ThemeProvider } from "@/lib/theme";
import { AppRoutes } from "./routes";
import { SessionProvider, useSession } from "./session";

function Boot() {
  const { t } = useI18n();
  const { boot, retryBoot } = useSession();
  if (boot === "loading") {
    return (
      <div
        className="flex min-h-dvh flex-col items-center justify-center gap-4 bg-background"
        aria-busy="true"
      >
        <BrandMark className="size-9" />
        <Spinner className="text-muted-foreground" />
        <span className="sr-only">{t("common.loading")}</span>
      </div>
    );
  }
  if (boot === "error") {
    return (
      <div className="flex min-h-dvh flex-col items-center justify-center gap-3 bg-background px-6 text-center">
        <span className="flex size-11 items-center justify-center rounded-xl border border-border bg-card shadow-sm">
          <CloudOffIcon className="size-5 text-muted-foreground" aria-hidden="true" />
        </span>
        <h1 className="text-base font-semibold">{t("boot.error_title")}</h1>
        <p className="max-w-sm text-sm text-muted-foreground">{t("boot.error_text")}</p>
        <Button variant="secondary" onClick={retryBoot} className="mt-2">
          <RotateCwIcon /> {t("common.retry")}
        </Button>
      </div>
    );
  }
  return (
    <ErrorBoundary variant="page">
      <ReauthProvider>
        <AppRoutes />
      </ReauthProvider>
    </ErrorBoundary>
  );
}

function WithToasts() {
  const { t } = useI18n();
  return (
    <ToastProvider closeLabel={t("common.close")}>
      <SessionProvider>
        <Boot />
      </SessionProvider>
    </ToastProvider>
  );
}

export function App() {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: { staleTime: 30_000, refetchOnWindowFocus: false },
          mutations: { retry: false },
        },
      }),
  );
  return (
    <ThemeProvider>
      <I18nProvider>
        <QueryClientProvider client={queryClient}>
          <TooltipProvider delayDuration={300}>
            <BrowserRouter>
              <WithToasts />
            </BrowserRouter>
          </TooltipProvider>
        </QueryClientProvider>
      </I18nProvider>
    </ThemeProvider>
  );
}
