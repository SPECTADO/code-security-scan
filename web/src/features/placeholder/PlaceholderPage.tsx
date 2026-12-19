import { CompassIcon, SparklesIcon } from "lucide-react";
import { Link, useLocation } from "react-router";
import { EmptyState } from "@/components/feedback/EmptyState";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { PageHeader } from "@/features/projects/parts";
import { type MessageKey, useI18n } from "@/i18n";

/** Screens that come after the look is approved (delivery order, ADR 0023). */
export function PlaceholderPage({ titleKey }: { titleKey: MessageKey }) {
  const { t } = useI18n();
  return (
    <>
      <PageHeader title={t(titleKey)}>
        <Badge tone="outline" className="mt-2">
          {t("common.coming_soon")}
        </Badge>
      </PageHeader>
      <Card>
        <EmptyState icon={SparklesIcon} title={t(titleKey)} text={t("placeholder.text")} />
      </Card>
    </>
  );
}

export function NotFoundPage() {
  const { t } = useI18n();
  const { pathname } = useLocation();
  return (
    <Card>
      <EmptyState
        icon={CompassIcon}
        title={t("notfound.title")}
        text={t("notfound.text", { path: pathname })}
        action={
          <Button asChild variant="secondary">
            <Link to="/projects">{t("notfound.home")}</Link>
          </Button>
        }
      />
    </Card>
  );
}
