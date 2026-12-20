import { NavLink } from "react-router";
import type { Project } from "@/api/types";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

/**
 * Sub-navigation of the project settings (General, Scanning, Schedules). Exported so the general
 * settings tab can show the same links; readers only see Scanning (a read-only summary).
 */
export function ProjectSettingsNav({ project }: { project: Project }) {
  const { t } = useI18n();
  const base = `/projects/${project.id}/settings`;
  const admin = project.my_access === "admin";
  const items = [
    ...(admin ? [{ to: base, end: true, label: t("scan_settings.nav_general") }] : []),
    { to: `${base}/scanning`, end: false, label: t("scan_settings.project_scanning_title") },
    ...(admin
      ? [{ to: `${base}/schedules`, end: false, label: t("scan_settings.project_schedules_title") }]
      : []),
  ];
  return (
    <nav
      aria-label={t("scan_settings.nav_label")}
      className="mb-5 flex gap-1 overflow-x-auto rounded-lg bg-muted p-1 sm:w-fit"
    >
      {items.map((i) => (
        <NavLink
          key={i.to}
          to={i.to}
          end={i.end}
          className={({ isActive }) =>
            cn(
              "inline-flex h-9 items-center rounded-md px-3 text-[0.8125rem] font-medium whitespace-nowrap text-muted-foreground sm:h-8",
              isActive ? "bg-card text-foreground shadow-sm" : "hover:text-foreground",
            )
          }
        >
          {i.label}
        </NavLink>
      ))}
    </nav>
  );
}
