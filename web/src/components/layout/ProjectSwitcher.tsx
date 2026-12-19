import { ChevronsUpDownIcon, FolderGit2Icon, LayoutGridIcon } from "lucide-react";
import { useMatch, useNavigate } from "react-router";
import { useRpc } from "@/api/queries";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

export function ProjectSwitcher() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const match = useMatch("/projects/:id/*");
  const currentId = match?.params.id;
  const { data } = useRpc("projects.list", { per_page: 200 });
  const current = data?.items.find((p) => p.id === currentId);
  const label = current?.name ?? t("nav.all_projects");
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        aria-label={`${t("nav.switch_project")}: ${label}`}
        className="group inline-flex h-9 max-w-[14rem] min-w-0 items-center gap-2 rounded-md border border-transparent px-2 text-sm font-medium text-foreground transition-colors hover:bg-accent data-[state=open]:bg-accent sm:max-w-xs"
      >
        <span className="flex size-5 shrink-0 items-center justify-center rounded bg-muted text-muted-foreground">
          {current ? (
            <FolderGit2Icon className="size-3.5" />
          ) : (
            <LayoutGridIcon className="size-3.5" />
          )}
        </span>
        <span className="truncate">{label}</span>
        <ChevronsUpDownIcon className="size-3.5 shrink-0 text-muted-foreground" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="w-72">
        <DropdownMenuItem onSelect={() => navigate("/projects")}>
          <LayoutGridIcon /> {t("nav.all_projects")}
        </DropdownMenuItem>
        {data && data.items.length > 0 ? (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuLabel>{t("nav.projects")}</DropdownMenuLabel>
            {data.items.map((p) => (
              <DropdownMenuItem
                key={p.id}
                onSelect={() => navigate(`/projects/${p.id}`)}
                className={cn(p.id === currentId && "bg-accent/60")}
              >
                <FolderGit2Icon />
                <span className="min-w-0 flex-1 truncate">{p.name}</span>
                <span className="truncate font-mono text-[0.6875rem] text-subtle-foreground">
                  {p.slug}
                </span>
              </DropdownMenuItem>
            ))}
          </>
        ) : null}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
