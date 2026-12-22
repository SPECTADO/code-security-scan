import { ExternalLinkIcon } from "lucide-react";
import type { MapNode, ProfileModelLayer } from "@/api/types";
import { Badge } from "@/components/ui/badge";
import { type MessageKey, useI18n } from "@/i18n";
import { repoPathUrl, routesOf } from "./logic";
import { linksOf, type MapModel, totalsOf } from "./mapModel";

function Stat({ label, value }: { label: string; value: number }) {
  const { formatNumber } = useI18n();
  return (
    <div className="rounded-md border border-border bg-muted/30 px-2.5 py-1.5">
      <dd className="text-sm font-semibold tabular-nums">{formatNumber(value)}</dd>
      <dt className="text-[0.6875rem] leading-4 text-muted-foreground">{label}</dt>
    </div>
  );
}

/** Everything known about one box of the map: description, numbers, routes, neighbours. */
export function NodeDetail({
  model,
  node,
  layer,
  repoUrl,
  commit,
  onSelect,
}: {
  model: MapModel;
  node: MapNode;
  layer: ProfileModelLayer | null;
  repoUrl: string;
  commit: string;
  onSelect: (id: string) => void;
}) {
  const { t, formatNumber } = useI18n();
  const desc = layer?.modules.find((m) => m.node_id === node.id);
  const nb = linksOf(model, node.id);
  const routes = routesOf(model.map, node.id);
  const link = node.path === "." ? null : repoPathUrl(repoUrl, commit, node.path);
  const container = model.containers.has(node.id);
  const showStats = container || node.kind === "module" || node.kind === "group";
  const stats = container ? totalsOf(model, node.id) : node;
  return (
    <div className="flex flex-col gap-4 text-sm">
      <div>
        <h4 className="text-xs font-medium text-muted-foreground">
          {t("profile.node_description")}
        </h4>
        {desc ? (
          <>
            <p className="mt-1 leading-6 text-pretty">{desc.description}</p>
            <p className="mt-1.5 text-xs text-subtle-foreground">{t("profile.written_by_model")}</p>
          </>
        ) : (
          <p className="mt-1 text-[0.8125rem] text-muted-foreground">
            {t("profile.node_no_description")}
          </p>
        )}
      </div>

      {node.path ? (
        <div>
          <h4 className="text-xs font-medium text-muted-foreground">{t("profile.node_path")}</h4>
          <p className="mt-1 font-mono text-xs break-all">{node.path}</p>
          {link ? (
            <a
              href={link}
              target="_blank"
              rel="noreferrer noopener"
              className="mt-1.5 inline-flex items-center gap-1 rounded text-[0.8125rem] text-link hover:underline"
            >
              {t("profile.node_open_repo")}{" "}
              <ExternalLinkIcon className="size-3" aria-hidden="true" />
            </a>
          ) : null}
        </div>
      ) : null}

      {showStats ? (
        <dl className="grid grid-cols-4 gap-2">
          <Stat label={t("profile.node_files")} value={stats.files} />
          <Stat label={t("profile.node_units")} value={stats.units} />
          <Stat label={t("profile.node_entry_points")} value={stats.entry_points} />
          <Stat label={t("profile.node_sinks")} value={stats.sinks} />
        </dl>
      ) : null}

      {node.tech.length > 0 ? (
        <div>
          <h4 className="text-xs font-medium text-muted-foreground">{t("profile.node_tech")}</h4>
          <ul className="mt-1.5 flex flex-wrap gap-1.5">
            {node.tech.map((x) => (
              <li key={x}>
                <Badge tone="neutral">{x}</Badge>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {routes.length > 0 ? (
        <div>
          <h4 className="text-xs font-medium text-muted-foreground">{t("profile.node_routes")}</h4>
          <ul className="mt-1.5 flex flex-col gap-1">
            {routes.map((r) => (
              <li
                key={`${r.kind}-${r.method}-${r.route}`}
                className="flex min-w-0 items-baseline gap-2 text-[0.8125rem]"
              >
                {r.method ? (
                  <span className="w-11 shrink-0 font-mono text-[0.6875rem] font-semibold text-link">
                    {r.method}
                  </span>
                ) : (
                  <span className="w-11 shrink-0 text-[0.6875rem] text-subtle-foreground">
                    {t(`profile.entry_kind_${r.kind}` as MessageKey) ===
                    `profile.entry_kind_${r.kind}`
                      ? r.kind
                      : t(`profile.entry_kind_${r.kind}` as MessageKey)}
                  </span>
                )}
                <span className="min-w-0 font-mono text-xs break-all">{r.route}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {node.hub ? (
        <p className="rounded-md border border-primary/30 bg-primary/5 px-2.5 py-2 text-[0.8125rem] leading-5">
          {t("profile.node_hub_text", { n: formatNumber(node.used_by) })}
        </p>
      ) : null}

      {(["uses", "usedBy"] as const).map((dir) =>
        nb[dir].length > 0 ? (
          <div key={dir}>
            <h4 className="text-xs font-medium text-muted-foreground">
              {dir === "uses" ? t("profile.node_uses") : t("profile.node_used_by")}
            </h4>
            <ul className="mt-1.5 flex flex-wrap gap-1.5">
              {nb[dir].map((x) => (
                <li key={x.node.id}>
                  <button
                    type="button"
                    onClick={() => onSelect(x.node.id)}
                    className="inline-flex max-w-full items-center gap-1.5 rounded-md border border-border bg-card px-2 py-1 text-left text-[0.8125rem] outline-none hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring"
                  >
                    <span className="min-w-0 break-words">{x.node.label}</span>
                    <span className="shrink-0 text-[0.6875rem] text-subtle-foreground">
                      {x.kinds.map((k) => t(`profile.edge_${k}` as MessageKey)).join(", ")}
                      {x.weight > 1 ? ` · ${formatNumber(x.weight)}` : ""}
                      {x.bothWays ? " ⇄" : ""}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ) : null,
      )}
    </div>
  );
}
