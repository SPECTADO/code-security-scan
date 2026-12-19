import { ArrowLeftIcon, CompassIcon, FolderGit2Icon } from "lucide-react";
import { Link, useLocation, useNavigate } from "react-router";
import { EmptyState } from "@/components/feedback/EmptyState";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { useI18n } from "@/i18n";

/** Unknown path inside the signed-in app. */
export function NotFoundPage() {
  const { t } = useI18n();
  const { pathname } = useLocation();
  const navigate = useNavigate();
  return (
    <Card className="flex min-h-[min(28rem,calc(100dvh-12rem))] items-center justify-center">
      <EmptyState
        className="w-full min-w-0"
        art={
          <div className="mb-4 flex flex-col items-center gap-3">
            <span
              aria-hidden="true"
              className="text-5xl font-semibold tracking-tight text-border-strong tabular-nums"
            >
              404
            </span>
            <span className="flex size-11 items-center justify-center rounded-xl border border-border bg-card shadow-sm">
              <CompassIcon className="size-5 text-muted-foreground" aria-hidden="true" />
            </span>
          </div>
        }
        title={t("notfound.title")}
        text={
          <>
            {t("apperror.notfound_text")}
            <code className="mt-2 block rounded-md bg-muted px-2 py-1 font-mono text-xs break-all text-muted-foreground">
              {pathname}
            </code>
          </>
        }
        action={
          <>
            <Button variant="secondary" onClick={() => navigate(-1)}>
              <ArrowLeftIcon /> {t("common.back")}
            </Button>
            <Button asChild>
              <Link to="/projects">
                <FolderGit2Icon /> {t("notfound.home")}
              </Link>
            </Button>
          </>
        }
      />
    </Card>
  );
}
