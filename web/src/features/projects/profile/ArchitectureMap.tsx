import {
  ChevronDownIcon,
  ChevronsDownUpIcon,
  ChevronsUpDownIcon,
  LayoutListIcon,
  MaximizeIcon,
  MinusIcon,
  NetworkIcon,
  PlusIcon,
  SearchIcon,
  XIcon,
} from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import type {
  ArchitectureMap,
  MapEdgeKind,
  MapNode,
  MapNodeKind,
  ProfileModelLayer,
} from "@/api/types";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { centreOn, fitView, shortPath, type View, wrapLabel, zoomAt } from "./logic";
import {
  BOX_H,
  buildModel,
  defaultExpanded,
  descendantsOf,
  displayLabel,
  focusOf,
  holdsCode,
  layoutView,
  type MapModel,
  type PlacedBox,
  type RowId,
  reveal,
  SMALL_MAP,
  searchNodes,
  strokeFor,
  totalsOf,
  type ViewLayout,
} from "./mapModel";
import { NodeDetail } from "./NodeDetail";

const KIND_BAR: Record<MapNodeKind, string> = {
  module: "fill-primary/45 dark:fill-link/55",
  group: "fill-subtle-foreground",
  app: "fill-primary dark:fill-link",
  package: "fill-state-info",
  datastore: "fill-chart-2",
  external_service: "fill-chart-3",
  client: "fill-chart-4",
};
const EDGE_STYLE: Record<MapEdgeKind, string> = {
  import: "stroke-subtle-foreground/60",
  call: "stroke-subtle-foreground/60",
  uses_datastore: "stroke-chart-2/75",
  uses_service: "stroke-chart-3/80",
  serves: "stroke-chart-4/75",
};
const EDGE_DASH: Partial<Record<MapEdgeKind, string>> = {
  uses_service: "6 4",
  serves: "2 4",
};
const ROW_KEY: Record<RowId, MessageKey> = {
  client: "profile.map_row_client",
  entry: "profile.map_row_entry",
  service: "profile.map_row_service",
  shared: "profile.map_row_shared",
  data_access: "profile.map_row_data_access",
  data: "profile.map_row_data",
};

/** "1 module" or "{n} modules". */
function modulesText(
  t: ReturnType<typeof useI18n>["t"],
  formatNumber: (n: number) => string,
  n: number,
): string {
  return n === 1 ? t("profile.map_one_module") : t("profile.map_n_modules", { n: formatNumber(n) });
}

/** "1 file" or "{n} files". */
function filesText(
  t: ReturnType<typeof useI18n>["t"],
  formatNumber: (n: number) => string,
  n: number,
): string {
  return n === 1 ? t("profile.map_one_file") : t("profile.node_n_files", { n: formatNumber(n) });
}

/** Shown name of a node: the model's name when there is one, else the path below its container. */
function useNames(model: MapModel, layer: ProfileModelLayer | null) {
  const { t } = useI18n();
  return useMemo(() => {
    const byModel = new Map((layer?.modules ?? []).map((m) => [m.node_id, m.name]));
    return (n: MapNode): { title: string; fromModel: boolean } => {
      const name = byModel.get(n.id);
      if (name) return { title: name, fromModel: true };
      if (n.path === "." && model.containers.has(n.id))
        return { title: t("profile.map_root"), fromModel: false };
      return { title: displayLabel(model, n), fromModel: false };
    };
  }, [model, layer, t]);
}

function Diagram({
  model,
  layout,
  layer,
  expanded,
  selected,
  centreRequest,
  onActivate,
  onCollapse,
  onSelect,
}: {
  model: MapModel;
  layout: ViewLayout;
  layer: ProfileModelLayer | null;
  expanded: ReadonlySet<string>;
  selected: string | null;
  centreRequest: { id: string; n: number } | null;
  onActivate: (id: string) => void;
  onCollapse: (id: string) => void;
  onSelect: (id: string | null) => void;
}) {
  const { t, formatNumber } = useI18n();
  const names = useNames(model, layer);
  const box = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ w: 900, h: 560 });
  const [view, setView] = useState<View>({ x: 0, y: 0, k: 1 });
  const fitted = useRef<string>("");
  const drag = useRef<{ x: number; y: number; moved: number } | null>(null);
  const wasDrag = useRef(false);

  useEffect(() => {
    const el = box.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => {
      const r = el.getBoundingClientRect();
      if (r.width > 0 && r.height > 0) setSize({ w: r.width, h: r.height });
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Fit when the layout or the container size changes.
  const key = `${layout.width}x${layout.height}@${Math.round(size.w)}x${Math.round(size.h)}`;
  useEffect(() => {
    if (fitted.current !== key) {
      fitted.current = key;
      setView(fitView(layout, size, 28));
    }
  }, [key, layout, size]);

  // A node chosen in the search is centred (after its container opened).
  const centred = useRef(0);
  useEffect(() => {
    if (!centreRequest || centred.current === centreRequest.n) return;
    const b = layout.boxes.find((x) => x.id === centreRequest.id);
    if (!b) return;
    centred.current = centreRequest.n;
    fitted.current = key;
    // on wide screens the details panel covers the right side: centre in the space left of it
    const room = size.w >= 1000 ? { w: size.w - 360, h: size.h } : size;
    setView((v) => centreOn(b, { ...v, k: Math.max(v.k, 0.85) }, room));
  }, [centreRequest, layout, size, key]);

  // Ctrl or Cmd with the wheel zooms; a plain wheel keeps scrolling the page.
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const onWheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      const r = el.getBoundingClientRect();
      setView((v) =>
        zoomAt(v, Math.exp(-e.deltaY * 0.0015), e.clientX - r.left, e.clientY - r.top),
      );
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, []);

  const focus = useMemo(
    () => focusOf(model, layout.edges, selected),
    [model, layout.edges, selected],
  );
  const centre = (f: number) => setView((v) => zoomAt(v, f, size.w / 2, size.h / 2));
  const click = (fn: () => void) => () => {
    if (wasDrag.current) {
      wasDrag.current = false;
      return;
    }
    fn();
  };
  const keys = (fn: () => void) => (e: React.KeyboardEvent) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fn();
    }
  };
  const nameOf = (id: string) => {
    const n = model.by.get(id);
    return n ? names(n).title : id;
  };

  const frame = (p: PlacedBox) => {
    const n = p.node;
    const on = selected === n.id;
    const dim = focus !== null && !focus.nodes.has(n.id);
    const title = names(n).title;
    return (
      <g key={`f-${n.id}`} className={cn("transition-opacity", dim && "opacity-40")}>
        <rect
          x={p.x}
          y={p.y}
          width={p.w}
          height={p.h}
          rx={14}
          className={cn(
            p.depth === 0 ? "fill-card/80" : "fill-muted/60",
            on ? "stroke-primary stroke-2 dark:stroke-link" : "stroke-border-strong/70",
          )}
          strokeDasharray={p.depth === 0 ? undefined : "4 3"}
        />
        {/* biome-ignore lint/a11y/useSemanticElements: an SVG group cannot be a <button> */}
        <g
          data-frame={n.id}
          role="button"
          tabIndex={0}
          aria-expanded={true}
          aria-label={t("profile.map_collapse_group", { name: title })}
          className="group/h cursor-pointer outline-none"
          onClick={click(() => onCollapse(n.id))}
          onKeyDown={keys(() => onCollapse(n.id))}
        >
          <title>{t("profile.map_collapse_group", { name: title })}</title>
          <rect
            x={p.x + 1}
            y={p.y + 1}
            width={p.w - 2}
            height={30}
            rx={13}
            className="fill-transparent group-hover/h:fill-accent/60 group-focus-visible/h:stroke-ring group-focus-visible/h:stroke-2"
          />
          <rect
            x={p.x + 12}
            y={p.y + 11}
            width={4}
            height={12}
            rx={2}
            className={KIND_BAR[n.kind]}
          />
          <text x={p.x + 24} y={p.y + 21} fontSize={12} className="fill-foreground font-semibold">
            {wrapLabel(title, Math.max(12, Math.floor((p.w - 90) / 7)), 1)[0]}
          </text>
          <text
            x={p.x + p.w - 14}
            y={p.y + 21}
            fontSize={11}
            textAnchor="end"
            className="fill-muted-foreground"
          >
            {t(`profile.node_kind_${n.kind}` as MessageKey)} −
          </text>
        </g>
      </g>
    );
  };

  const node = (p: PlacedBox) => {
    const n = p.node;
    const on = selected === n.id;
    const dim = focus !== null && !focus.nodes.has(n.id);
    const isContainer = model.containers.has(n.id) && !expanded.has(n.id);
    const { title, fromModel } = names(n);
    const badge = t("profile.map_used_by_short", { n: formatNumber(n.used_by) });
    // about 5.6 px per character at 10 px, plus the rounded ends
    const badgeW = Math.ceil(badge.length * 5.6 + 14);
    const lines = wrapLabel(
      title,
      n.hub ? Math.max(8, Math.floor((p.w - badgeW - 30) / 7.6)) : 25,
      2,
    );
    let sub: string;
    if (isContainer) {
      const tot = totalsOf(model, n.id);
      sub = `${t(`profile.node_kind_${n.kind}` as MessageKey)} · ${modulesText(t, formatNumber, tot.modules)}`;
    } else if (fromModel && n.path) sub = shortPath(displayLabel(model, n), 30);
    else if (holdsCode(n)) sub = filesText(t, formatNumber, n.files);
    else sub = t(`profile.node_kind_${n.kind}` as MessageKey);
    const label = isContainer
      ? t("profile.map_expand_group", { name: title })
      : `${title}, ${t(`profile.node_kind_${n.kind}` as MessageKey)}${
          n.hub ? `, ${t("profile.map_used_by_badge", { n: formatNumber(n.used_by) })}` : ""
        }`;
    const act = () => (isContainer ? onActivate(n.id) : onSelect(on ? null : n.id));
    return (
      // biome-ignore lint/a11y/useSemanticElements: an SVG group cannot be a <button>
      <g
        key={n.id}
        data-node={n.id}
        transform={`translate(${p.x} ${p.y})`}
        tabIndex={0}
        role="button"
        aria-pressed={isContainer ? undefined : on}
        aria-expanded={isContainer ? false : undefined}
        aria-label={label}
        className={cn(
          "group/n cursor-pointer outline-none transition-opacity",
          dim && "opacity-30",
        )}
        onClick={click(act)}
        onKeyDown={keys(act)}
      >
        <title>{label}</title>
        {isContainer ? (
          <rect
            x={5}
            y={5}
            width={p.w}
            height={p.h}
            rx={10}
            className="fill-muted stroke-border-strong/60"
          />
        ) : null}
        <rect
          width={p.w}
          height={p.h}
          rx={10}
          className={cn(
            "fill-card stroke-border-strong/70 transition-colors group-hover/n:stroke-subtle-foreground group-focus-visible/n:stroke-ring group-focus-visible/n:stroke-2",
            on && "stroke-primary stroke-2 dark:stroke-link",
          )}
        />
        <rect x={0} y={0} width={5} height={p.h} rx={2.5} className={KIND_BAR[n.kind]} />
        {lines.map((l, i) => (
          <text
            key={l}
            x={18}
            y={24 + i * 16}
            fontSize={13}
            className="fill-foreground font-semibold"
          >
            {l}
          </text>
        ))}
        <text
          x={18}
          y={BOX_H - 12}
          fontSize={11}
          className={cn("fill-muted-foreground", fromModel ? "font-mono" : "")}
        >
          {sub}
        </text>
        {isContainer ? (
          <text
            x={p.w - 14}
            y={BOX_H - 12}
            fontSize={14}
            textAnchor="end"
            className="fill-muted-foreground font-semibold"
          >
            +
          </text>
        ) : null}
        {n.hub ? (
          <g transform={`translate(${p.w - 10} 10)`}>
            <rect
              x={-badgeW}
              y={0}
              width={badgeW}
              height={18}
              rx={9}
              className="fill-primary/10 stroke-primary/40"
            />
            <text
              x={-badgeW / 2}
              y={12.5}
              fontSize={10}
              textAnchor="middle"
              className="fill-foreground font-medium"
            >
              {badge}
            </text>
          </g>
        ) : null}
      </g>
    );
  };

  return (
    <div
      ref={box}
      data-testid="map-diagram"
      className="relative h-[min(46rem,78vh)] touch-none overflow-hidden rounded-lg border border-border bg-muted/30 [background-image:radial-gradient(var(--border)_1px,transparent_1px)] [background-size:18px_18px]"
    >
      {/* biome-ignore lint/a11y/useSemanticElements: an SVG group; a fieldset cannot hold an SVG diagram */}
      <svg
        role="group"
        aria-label={t("profile.map_aria")}
        className="size-full cursor-grab select-none active:cursor-grabbing"
        onKeyDown={(e) => {
          if (e.key === "Escape") onSelect(null);
        }}
        onPointerDown={(e) => {
          wasDrag.current = false;
          drag.current = { x: e.clientX, y: e.clientY, moved: 0 };
          // capturing on a box would swallow its click, so only the background captures
          if (!(e.target as Element).closest("[data-node],[data-frame]"))
            e.currentTarget.setPointerCapture(e.pointerId);
        }}
        onPointerMove={(e) => {
          const d = drag.current;
          if (!d || e.buttons === 0) return;
          const dx = e.clientX - d.x;
          const dy = e.clientY - d.y;
          d.x = e.clientX;
          d.y = e.clientY;
          d.moved += Math.abs(dx) + Math.abs(dy);
          if (d.moved > 4) setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy }));
        }}
        onPointerUp={(e) => {
          const moved = (drag.current?.moved ?? 0) > 4;
          wasDrag.current = moved;
          drag.current = null;
          // a click on the empty background clears the focus
          if (!moved && !(e.target as Element).closest("[data-node],[data-frame]")) onSelect(null);
        }}
      >
        <defs>
          {(["", "-hot"] as const).map((s) => (
            <g key={s}>
              <marker
                id={`map-arrow${s}`}
                viewBox="0 0 8 8"
                refX="7"
                refY="4"
                markerUnits="userSpaceOnUse"
                markerWidth="9"
                markerHeight="9"
                orient="auto-start-reverse"
              >
                <path
                  d="M0 0.8 7 4 0 7.2z"
                  className={s ? "fill-primary dark:fill-link" : "fill-subtle-foreground/80"}
                />
              </marker>
            </g>
          ))}
        </defs>
        <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
          {layout.rows.map((r) => (
            <text
              key={r.id}
              x={0}
              y={r.y - 12}
              fontSize={11}
              className="fill-subtle-foreground font-medium tracking-wide uppercase"
            >
              {t(ROW_KEY[r.id])}
            </text>
          ))}
          {layout.boxes.filter((b) => b.frame).map(frame)}
          {layout.edges.map((e) => {
            const on = focus?.edges.has(e.key) ?? false;
            if (e.hubOnly && !on) return null;
            const dim = focus !== null && !on;
            const parts = e.kinds.map((k) => t(`profile.edge_${k}` as MessageKey)).join(", ");
            const tip = t("profile.map_edge_title", {
              from: nameOf(e.from),
              to: nameOf(e.to),
              kinds: parts,
              n: formatNumber(e.weight),
            });
            const marker = on ? "url(#map-arrow-hot)" : "url(#map-arrow)";
            return (
              <g
                key={e.key}
                data-edge={e.key}
                className={cn("transition-opacity", dim && "opacity-15")}
              >
                <title>{e.bothWays ? `${tip} ${t("profile.map_edge_both_ways")}` : tip}</title>
                <path d={e.d} fill="none" stroke="transparent" strokeWidth={12} />
                <path
                  d={e.d}
                  fill="none"
                  strokeWidth={strokeFor(e.weight) + (on ? 0.75 : 0)}
                  strokeDasharray={EDGE_DASH[e.kind]}
                  strokeLinecap="round"
                  markerEnd={marker}
                  markerStart={e.bothWays ? marker : undefined}
                  className={on ? "stroke-primary dark:stroke-link" : EDGE_STYLE[e.kind]}
                />
              </g>
            );
          })}
          {layout.boxes.filter((b) => !b.frame).map(node)}
        </g>
      </svg>

      <div className="absolute top-3 right-3 flex flex-col gap-1 rounded-lg border border-border bg-card/95 p-1 shadow-sm backdrop-blur">
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={t("profile.map_zoom_in")}
          onClick={() => centre(1.25)}
        >
          <PlusIcon />
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={t("profile.map_zoom_out")}
          onClick={() => centre(0.8)}
        >
          <MinusIcon />
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={t("profile.map_fit")}
          onClick={() => setView(fitView(layout, size, 28))}
        >
          <MaximizeIcon />
        </Button>
      </div>
    </div>
  );
}

function Legend() {
  const { t } = useI18n();
  const kinds: MapNodeKind[] = ["app", "package", "group", "module", "client", "datastore"];
  const swatch = (k: MapNodeKind) => (
    <svg viewBox="0 0 8 12" className="h-3 w-2" aria-hidden="true">
      <rect width="5" height="12" rx="2" className={KIND_BAR[k]} />
    </svg>
  );
  return (
    <ul
      aria-label={t("profile.legend_title")}
      className="flex flex-wrap gap-x-4 gap-y-1.5 text-xs text-muted-foreground"
    >
      {kinds.map((k) => (
        <li key={k} className="flex items-center gap-1.5">
          {swatch(k)}
          {t(`profile.node_kind_${k}` as MessageKey)}
        </li>
      ))}
      <li className="flex items-center gap-1.5">
        {swatch("external_service")}
        {t("profile.node_kind_external_service")}
      </li>
      <li className="flex items-center gap-1.5">
        <svg viewBox="0 0 28 10" className="h-2.5 w-7" aria-hidden="true">
          <path d="M1 2.5h26" className="stroke-subtle-foreground/70" strokeWidth={1.2} />
          <path d="M1 7.5h26" className="stroke-subtle-foreground/70" strokeWidth={3.5} />
        </svg>
        {t("profile.legend_weight")}
      </li>
      <li className="flex items-center gap-1.5">
        <svg viewBox="0 0 28 10" className="h-2.5 w-7" aria-hidden="true">
          <path d="M5 5h18" className="stroke-subtle-foreground" strokeWidth={1.4} />
          <path d="M0 5l6-3.5v7z M28 5l-6-3.5v7z" className="fill-subtle-foreground" />
        </svg>
        {t("profile.legend_both_ways")}
      </li>
      <li className="flex items-center gap-1.5">
        <span className="rounded-full border border-primary/40 bg-primary/10 px-1.5 text-[0.625rem] leading-4 text-foreground">
          {t("profile.map_used_by_short", { n: "N" })}
        </span>
        {t("profile.legend_hub")}
      </li>
    </ul>
  );
}

function ContainerDetail({
  model,
  node,
  onSelect,
}: {
  model: MapModel;
  node: MapNode;
  onSelect: (id: string) => void;
}) {
  const { t, formatNumber } = useI18n();
  const tot = totalsOf(model, node.id);
  const kids = model.children.get(node.id) ?? [];
  return (
    <div className="mb-4 flex flex-col gap-2 text-sm">
      <p className="text-[0.8125rem] text-muted-foreground">
        {t("profile.map_container_text", { n: formatNumber(tot.modules) })}
      </p>
      <h4 className="text-xs font-medium text-muted-foreground">{t("profile.map_contains")}</h4>
      <ul className="flex flex-wrap gap-1.5">
        {kids.map((id) => {
          const n = model.by.get(id);
          if (!n) return null;
          return (
            <li key={id}>
              <button
                type="button"
                onClick={() => onSelect(id)}
                className="inline-flex max-w-full items-center gap-1.5 rounded-md border border-border bg-card px-2 py-1 text-left text-[0.8125rem] outline-none hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring"
              >
                <span className="min-w-0 break-words">{displayLabel(model, n)}</span>
                {model.containers.has(id) ? (
                  <span className="shrink-0 text-[0.6875rem] text-subtle-foreground">
                    {modulesText(t, formatNumber, totalsOf(model, id).modules)}
                  </span>
                ) : null}
              </button>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function NodePanel({
  model,
  node,
  layer,
  repoUrl,
  commit,
  onSelect,
  onClose,
}: {
  model: MapModel;
  node: MapNode;
  layer: ProfileModelLayer | null;
  repoUrl: string;
  commit: string;
  onSelect: (id: string | null) => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const names = useNames(model, layer);
  return (
    <aside
      aria-label={t("profile.node_panel_aria", { name: node.label })}
      className="min-w-0 rounded-lg border border-border bg-card lg:absolute lg:top-3 lg:right-16 lg:bottom-3 lg:w-[21rem] lg:overflow-y-auto lg:shadow-lg"
      data-testid="node-panel"
    >
      <div className="p-4">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <Badge tone="neutral">{t(`profile.node_kind_${node.kind}` as MessageKey)}</Badge>
            <h3 className="mt-1.5 text-[0.9375rem] leading-6 font-semibold break-words">
              {names(node).title}
            </h3>
          </div>
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={onClose}
            aria-label={t("profile.node_close")}
          >
            <XIcon />
          </Button>
        </div>
        <div className="mt-3 border-t border-border pt-3">
          {model.containers.has(node.id) ? (
            <ContainerDetail model={model} node={node} onSelect={(id) => onSelect(id)} />
          ) : null}
          <NodeDetail
            model={model}
            node={node}
            layer={layer}
            repoUrl={repoUrl}
            commit={commit}
            onSelect={(id) => onSelect(id)}
          />
        </div>
      </div>
    </aside>
  );
}

/** The phone-friendly alternative: modules by top-level container, each collapsible. */
function ModuleList({
  model,
  layer,
  repoUrl,
  commit,
  selected,
  onSelect,
}: {
  model: MapModel;
  layer: ProfileModelLayer | null;
  repoUrl: string;
  commit: string;
  selected: string | null;
  onSelect: (id: string | null) => void;
}) {
  const { t, formatNumber } = useI18n();
  const names = useNames(model, layer);
  const outside: { key: string; title: string; kinds: MapNodeKind[] }[] = [
    { key: "clients", title: t("profile.map_row_client"), kinds: ["client"] },
    { key: "datastores", title: t("profile.node_kind_datastore"), kinds: ["datastore"] },
    {
      key: "services",
      title: t("profile.node_kind_external_service"),
      kinds: ["external_service"],
    },
  ];
  const sections: {
    key: string;
    title: string;
    sub: string | null;
    base: string | null;
    nodes: MapNode[];
  }[] = [];
  const loose: MapNode[] = [];
  for (const id of model.roots) {
    const n = model.by.get(id);
    if (!n) continue;
    if (model.containers.has(id)) {
      const nodes = descendantsOf(model, id)
        .map((x) => model.by.get(x))
        .filter((x): x is MapNode => !!x && !model.containers.has(x.id))
        .sort((a, b) => (a.path ?? a.label).localeCompare(b.path ?? b.label));
      sections.push({
        key: id,
        title: names(n).title,
        sub: t(`profile.node_kind_${n.kind}` as MessageKey),
        base: n.path && n.path !== "." ? n.path : null,
        nodes,
      });
    } else if (holdsCode(n)) loose.push(n);
  }
  if (loose.length)
    sections.push({
      key: "other",
      title: t("profile.map_ungrouped"),
      sub: null,
      base: null,
      nodes: loose,
    });
  for (const o of outside)
    sections.push({
      key: o.key,
      title: o.title,
      sub: null,
      base: null,
      nodes: model.map.nodes.filter((n) => o.kinds.includes(n.kind)),
    });
  // A small map lists everything; a large one opens with its sections closed.
  const [open, setOpen] = useState<Set<string>>(() =>
    model.codeCount <= SMALL_MAP ? new Set(sections.map((x) => x.key)) : new Set(),
  );
  const isOpen = (key: string, nodes: MapNode[]) =>
    open.has(key) || !model.containers.has(key) || nodes.some((n) => n.id === selected);
  const toggle = (key: string) =>
    setOpen((o) => {
      const next = new Set(o);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  const relPath = (base: string | null, path: string | null) =>
    path && base && path.startsWith(`${base}/`) ? path.slice(base.length + 1) : path;
  return (
    <section className="flex flex-col gap-5" aria-label={t("profile.map_list_aria")}>
      {sections
        .filter((s) => s.nodes.length > 0)
        .map((s) => (
          <section key={s.key}>
            <h4 className="mb-2 text-xs font-semibold tracking-wide text-muted-foreground uppercase">
              {model.containers.has(s.key) ? (
                <button
                  type="button"
                  aria-expanded={isOpen(s.key, s.nodes)}
                  onClick={() => toggle(s.key)}
                  className="flex w-full items-center gap-2 rounded py-1 text-left uppercase outline-none focus-visible:outline-2 focus-visible:outline-ring"
                >
                  <ChevronDownIcon
                    className={cn(
                      "size-3.5 shrink-0 transition-transform",
                      !isOpen(s.key, s.nodes) && "-rotate-90",
                    )}
                    aria-hidden="true"
                  />
                  <span className="min-w-0 break-words">{s.title}</span>
                  <span className="font-normal normal-case">
                    {s.sub} · {modulesText(t, formatNumber, totalsOf(model, s.key).modules)}
                  </span>
                </button>
              ) : (
                <span className="min-w-0 break-words">{s.title}</span>
              )}
            </h4>
            <ul
              hidden={!isOpen(s.key, s.nodes)}
              className="divide-y divide-border overflow-hidden rounded-lg border border-border bg-card"
            >
              {s.nodes.map((n) => (
                <li key={n.id}>
                  <details
                    open={selected === n.id}
                    onToggle={(e) => {
                      const open = (e.currentTarget as HTMLDetailsElement).open;
                      if (open && selected !== n.id) onSelect(n.id);
                      if (!open && selected === n.id) onSelect(null);
                    }}
                    className="group/m"
                  >
                    <summary
                      aria-label={t("profile.node_expand", { name: n.label })}
                      className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3 outline-none focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-ring [&::-webkit-details-marker]:hidden"
                    >
                      <span className="min-w-0">
                        <span className="flex flex-wrap items-center gap-1.5 text-sm font-medium break-words">
                          {names(n).title}
                          {n.hub ? (
                            <span className="rounded-full border border-primary/40 bg-primary/10 px-1.5 text-[0.625rem] leading-4 font-normal">
                              {t("profile.map_used_by_short", { n: formatNumber(n.used_by) })}
                            </span>
                          ) : null}
                        </span>
                        <span className="mt-0.5 block text-xs text-muted-foreground break-all">
                          {relPath(s.base, n.path) ??
                            t(`profile.node_kind_${n.kind}` as MessageKey)}
                          {n.files > 0 ? ` · ${filesText(t, formatNumber, n.files)}` : ""}
                        </span>
                      </span>
                      <ChevronDownIcon
                        className="size-4 shrink-0 text-muted-foreground transition-transform group-open/m:rotate-180"
                        aria-hidden="true"
                      />
                    </summary>
                    <div className="border-t border-border bg-muted/20 px-4 py-4">
                      <NodeDetail
                        model={model}
                        node={n}
                        layer={layer}
                        repoUrl={repoUrl}
                        commit={commit}
                        onSelect={onSelect}
                      />
                    </div>
                  </details>
                </li>
              ))}
            </ul>
          </section>
        ))}
    </section>
  );
}

function MapSearch({
  model,
  layer,
  onPick,
}: {
  model: MapModel;
  layer: ProfileModelLayer | null;
  onPick: (id: string) => void;
}) {
  const { t } = useI18n();
  const names = useNames(model, layer);
  const [q, setQ] = useState("");
  const [active, setActive] = useState(0);
  const hits = useMemo(() => searchNodes(model, q), [model, q]);
  const listId = useId();
  const pick = (id: string) => {
    onPick(id);
    setQ("");
    setActive(0);
  };
  return (
    <div className="relative w-full sm:max-w-xs">
      <SearchIcon
        className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-subtle-foreground"
        aria-hidden="true"
      />
      <Input
        type="search"
        role="combobox"
        aria-expanded={hits.length > 0}
        aria-controls={listId}
        aria-autocomplete="list"
        aria-activedescendant={hits[active] ? `${listId}-${active}` : undefined}
        aria-label={t("profile.map_search_label")}
        placeholder={t("profile.map_search_placeholder")}
        value={q}
        onChange={(e) => {
          setQ(e.target.value);
          setActive(0);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") {
            e.preventDefault();
            setActive((a) => Math.min(a + 1, Math.max(0, hits.length - 1)));
          } else if (e.key === "ArrowUp") {
            e.preventDefault();
            setActive((a) => Math.max(0, a - 1));
          } else if (e.key === "Enter" && hits[active]) {
            e.preventDefault();
            pick(hits[active].id);
          } else if (e.key === "Escape") setQ("");
        }}
        className="h-8 pl-8 text-[0.8125rem]"
      />
      {q.trim() !== "" && hits.length === 0 ? (
        <p className="absolute top-full right-0 left-0 z-20 mt-1 rounded-md border border-border bg-popover px-3 py-2 text-[0.8125rem] text-muted-foreground shadow-lg">
          {t("profile.map_search_none")}
        </p>
      ) : null}
      {hits.length > 0 ? (
        <div
          id={listId}
          role="listbox"
          aria-label={t("profile.map_search_label")}
          className="absolute top-full right-0 left-0 z-20 mt-1 max-h-72 overflow-y-auto rounded-md border border-border bg-popover p-1 shadow-lg"
        >
          {hits.map((n, i) => (
            // biome-ignore lint/a11y/useKeyWithClickEvents: the input handles the keys (combobox)
            <div
              key={n.id}
              id={`${listId}-${i}`}
              role="option"
              tabIndex={-1}
              aria-selected={i === active}
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => pick(n.id)}
              className={cn(
                "cursor-pointer rounded px-2 py-1.5 text-[0.8125rem]",
                i === active ? "bg-accent" : "hover:bg-accent/60",
              )}
            >
              <span className="block font-medium break-words">{names(n).title}</span>
              <span className="block font-mono text-[0.6875rem] text-muted-foreground break-all">
                {n.path ?? t(`profile.node_kind_${n.kind}` as MessageKey)}
              </span>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}

/** The architecture map card: interactive diagram with a side panel, or a list on phones. */
export function ArchitectureMapCard({
  map,
  layer,
  repoUrl,
  commit,
}: {
  map: ArchitectureMap;
  layer: ProfileModelLayer | null;
  repoUrl: string;
  commit: string;
}) {
  const { t, formatNumber } = useI18n();
  const model = useMemo(() => buildModel(map), [map]);
  const [expanded, setExpanded] = useState<Set<string>>(() => defaultExpanded(model));
  const [selected, setSelected] = useState<string | null>(null);
  const [mode, setMode] = useState<"diagram" | "list">("diagram");
  const [centreRequest, setCentreRequest] = useState<{ id: string; n: number } | null>(null);
  const seen = useRef(model);
  useEffect(() => {
    if (seen.current !== model) {
      seen.current = model;
      setExpanded(defaultExpanded(model));
      setSelected(null);
    }
  }, [model]);
  const layout = useMemo(() => layoutView(model, expanded), [model, expanded]);
  const node = selected ? (model.by.get(selected) ?? null) : null;
  const omitted = map.omitted.nodes + map.omitted.edges + map.omitted.routes;
  const show = (id: string | null) => {
    if (id) {
      setExpanded((e) => reveal(model, e, id));
      setCentreRequest((c) => ({ id, n: (c?.n ?? 0) + 1 }));
    }
    setSelected(id);
  };
  const activate = (id: string) => {
    setExpanded((e) => new Set([...e, id]));
    setSelected(id);
  };
  const collapse = (id: string) => {
    setExpanded((e) => {
      const next = new Set(e);
      next.delete(id);
      for (const d of descendantsOf(model, id)) next.delete(d);
      return next;
    });
    setSelected(id);
  };
  return (
    <Card data-testid="architecture-map">
      <CardHeader className="flex-col gap-3 sm:flex-row">
        <div className="min-w-0">
          <CardTitle className="text-base">{t("profile.map_title")}</CardTitle>
          <CardDescription className="mt-1 max-w-[62ch] leading-5 text-pretty">
            {t("profile.map_text")}
          </CardDescription>
        </div>
        {/* biome-ignore lint/a11y/useSemanticElements: a segmented toggle, not a form group */}
        <div
          role="group"
          aria-label={t("profile.map_title")}
          className="hidden shrink-0 rounded-md border border-border-strong/70 bg-card p-0.5 md:inline-flex"
        >
          {(["diagram", "list"] as const).map((m) => (
            <button
              key={m}
              type="button"
              aria-pressed={mode === m}
              onClick={() => setMode(m)}
              className={cn(
                "inline-flex h-7 items-center gap-1.5 rounded-[0.3125rem] px-2.5 text-xs font-medium outline-none focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring",
                mode === m
                  ? "bg-primary text-primary-foreground"
                  : "text-muted-foreground hover:bg-accent hover:text-foreground",
              )}
            >
              {m === "diagram" ? (
                <NetworkIcon className="size-3.5" />
              ) : (
                <LayoutListIcon className="size-3.5" />
              )}
              {t(m === "diagram" ? "profile.map_view_diagram" : "profile.map_view_list")}
            </button>
          ))}
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {map.nodes.length === 0 ? (
          <p className="py-8 text-center text-sm text-muted-foreground">{t("profile.map_empty")}</p>
        ) : (
          <>
            {map.collapsed ? <Alert tone="info">{t("profile.map_collapsed")}</Alert> : null}
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <MapSearch model={model} layer={layer} onPick={show} />
              {model.containers.size > 0 ? (
                <div
                  className={cn("flex gap-1.5", mode === "diagram" ? "hidden md:flex" : "hidden")}
                >
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => setExpanded(new Set(model.containers))}
                  >
                    <ChevronsUpDownIcon />
                    {t("profile.map_expand_all")}
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      setExpanded(new Set());
                      setSelected(null);
                    }}
                  >
                    <ChevronsDownUpIcon />
                    {t("profile.map_collapse_all")}
                  </Button>
                </div>
              ) : null}
            </div>
            <div className={cn(mode === "diagram" ? "hidden md:block" : "hidden")}>
              {/* On wide screens the panel floats over the diagram, so the map keeps its size. */}
              <div className="relative flex flex-col gap-3">
                <Diagram
                  model={model}
                  layout={layout}
                  layer={layer}
                  expanded={expanded}
                  selected={selected}
                  centreRequest={centreRequest}
                  onActivate={activate}
                  onCollapse={collapse}
                  onSelect={setSelected}
                />
                {node ? (
                  <NodePanel
                    model={model}
                    node={node}
                    layer={layer}
                    repoUrl={repoUrl}
                    commit={commit}
                    onSelect={show}
                    onClose={() => setSelected(null)}
                  />
                ) : null}
              </div>
              <div className="mt-2.5 flex flex-col gap-2">
                <Legend />
                <p className="text-xs text-subtle-foreground">{t("profile.map_hint")}</p>
              </div>
            </div>
            <div className={cn(mode === "diagram" ? "md:hidden" : "block")}>
              <ModuleList
                model={model}
                layer={layer}
                repoUrl={repoUrl}
                commit={commit}
                selected={selected}
                onSelect={setSelected}
              />
            </div>
            {omitted > 0 ? (
              <p className="text-xs text-muted-foreground">
                {t("profile.map_omitted", {
                  list: (["nodes", "edges", "routes"] as const)
                    .filter((k) => map.omitted[k] > 0)
                    .map((k) => t(`profile.map_omitted_${k}`, { n: formatNumber(map.omitted[k]) }))
                    .join(", "),
                })}
              </p>
            ) : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}
