import { Link } from "react-router";
import type { Project, RepoAccess, ScanKindAvailability } from "@/api/types";
import { useMe } from "@/app/session";
import { useI18n } from "@/i18n";
import { reasonView } from "./availability";

/** One line under a disabled scan type: the reason and, for an administrator, the way to fix it. */
export function UnavailableReason({
  availability,
  project,
}: {
  availability: ScanKindAvailability;
  project: Pick<Project, "id"> & { repo_access?: RepoAccess | null };
}) {
  const { t } = useI18n();
  const me = useMe();
  const view = reasonView(availability, project, me.user.role === "admin", t);
  if (!view) return null;
  return (
    <span className="mt-1.5 block text-[0.8125rem] leading-5 text-state-warn">
      <span className="font-medium">{t("scans.kind.unavailable")}.</span> {view.text}
      {view.fix ? (
        <>
          {" "}
          <Link
            to={view.fix.to}
            className="font-medium whitespace-nowrap text-link underline-offset-2 hover:underline"
          >
            {view.fix.label}
          </Link>
        </>
      ) : null}
    </span>
  );
}
