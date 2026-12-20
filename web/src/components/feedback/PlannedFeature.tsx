import { ConstructionIcon } from "lucide-react";
import { Card } from "@/components/ui/card";
import { useI18n } from "@/i18n";

/**
 * Placeholder of a stage-2 screen whose route and navigation exist (work package WP1) but whose
 * content a later work package builds. The API answers `not_implemented` for its methods until
 * then, so the placeholder makes no calls.
 */
export function PlannedFeature({
  title,
  headingLevel = 2,
}: {
  title: string;
  headingLevel?: 1 | 2;
}) {
  const { t } = useI18n();
  const Heading = headingLevel === 1 ? "h1" : "h2";
  return (
    <section aria-labelledby="planned-feature-title">
      <Heading
        id="planned-feature-title"
        className="mb-4 text-[1.125rem] leading-7 font-semibold tracking-tight"
      >
        {title}
      </Heading>
      <Card>
        <div className="flex flex-col items-center px-6 py-12 text-center">
          <ConstructionIcon className="mb-4 size-6 text-muted-foreground" aria-hidden="true" />
          <p className="text-sm font-semibold">{t("planned.title")}</p>
          <p className="mt-1 max-w-md text-sm text-muted-foreground">{t("planned.text")}</p>
        </div>
      </Card>
    </section>
  );
}
