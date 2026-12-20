import { NavLink } from "react-router";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

/** Sub-navigation of the two LLM screens (connectors and models, agent groups). */
export function LlmNav() {
  const { t } = useI18n();
  const items = [
    { to: "/admin/llm", end: true, label: t("llm.nav_connectors") },
    { to: "/admin/llm/groups", end: false, label: t("llm.nav_groups") },
  ];
  return (
    <nav aria-label={t("llm.nav_label")} className="mb-5 flex gap-1 border-b border-border">
      {items.map((i) => (
        <NavLink
          key={i.to}
          to={i.to}
          end={i.end}
          className={({ isActive }) =>
            cn(
              "relative inline-flex h-10 items-center px-3 text-sm font-medium text-muted-foreground hover:text-foreground",
              "after:absolute after:inset-x-2 after:-bottom-px after:h-0.5 after:rounded-full after:bg-transparent",
              isActive && "text-foreground after:bg-primary dark:after:bg-link",
            )
          }
        >
          {i.label}
        </NavLink>
      ))}
    </nav>
  );
}
