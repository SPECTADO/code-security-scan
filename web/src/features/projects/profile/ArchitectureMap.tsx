import {
  ChevronDownIcon,
  LayoutListIcon,
  MaximizeIcon,
  MinusIcon,
  NetworkIcon,
  PlusIcon,
  XIcon,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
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
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import {
  fitView,
  layoutMap,
  type MapLayout,
  moduleGroups,
  NODE_H,
  nodeById,
  outsideNodes,
  shortPath,
  touching,
  type View,
  wrapLabel,
  zoomAt,
} from "./logic";
import { NodeDetail } from "./NodeDetail";

const KIND_BAR: Record<MapNodeKind, string> = {
  module: "fill-primary dark:fill-link",
  group: "fill-primary dark:fill-link",
  datastore: "fill-chart-2",
  external_service: "fill-chart-3",
  client: "fill-chart-4",
};
const EDGE_STYLE: Record<MapEdgeKind, string> = {
  import: "stroke-border-strong",
  call: "stroke-primary/55 dark:stroke-link/60",
  uses_datastore: "stroke-chart-2/70",
  uses_service: "stroke-chart-3/80",
  serves: "stroke-subtle-foreground/70",
};
const EDGE_DASH: Partial<Record<MapEdgeKind, string>> = {
  uses_service: "6 4",
  serves: "2 4",
  uses_datastore: "",
};

/** Height kept free at the bottom of the diagram for the legend. */
const LEGEND_ROOM = 56;

function Diagram({
  layout,
  selected,
  onSelect,
}: {
  layout: MapLayout;
  selected: string | null;
  onSelect: (id: string | null) => void;
}) {
  const { t } = useI18n();
  const box = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ w: 900, h: 520 });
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

  // Fit when the layout or the container size changes, until the person moves the view.
  const key = `${layout.width}x${layout.height}@${Math.round(size.w)}x${Math.round(size.h)}`;
  useEffect(() => {
    if (fitted.current !== key) {
      fitted.current = key;
      setView(fitView(layout, size, 24, LEGEND_ROOM));
    }
  }, [key, layout, size]);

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

  const hot = useMemo(
    () => (selected ? touching(layout.edges, selected) : null),
    [layout, selected],
  );
  const centre = (f: number) => setView((v) => zoomAt(v, f, size.w / 2, size.h / 2));

  return (
    <div
      ref={box}
      data-testid="map-diagram"
      className="relative h-[min(46rem,80vh)] touch-none overflow-hidden rounded-lg border border-border bg-muted/30 [background-image:radial-gradient(var(--border)_1px,transparent_1px)] [background-size:18px_18px]"
    >
      {/* biome-ignore lint/a11y/noStaticElementInteractions: pan surface; every box is a keyboard-reachable button */}
      {/* biome-ignore lint/a11y/useSemanticElements: an SVG group; a fieldset cannot hold an SVG diagram */}
      <svg
        role="group"
        aria-label={t("profile.map_aria")}
        className="size-full cursor-grab select-none active:cursor-grabbing"
        onPointerDown={(e) => {
          wasDrag.current = false;
          drag.current = { x: e.clientX, y: e.clientY, moved: 0 };
          // capturing on a box would swallow its click, so only the background captures
          if (!(e.target as Element).closest("[data-node]"))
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
        onPointerUp={() => {
          wasDrag.current = (drag.current?.moved ?? 0) > 4;
          drag.current = null;
        }}
      >
        <defs>
          <marker
            id="map-arrow"
            viewBox="0 0 8 8"
            refX="7"
            refY="4"
            markerWidth="7"
            markerHeight="7"
            orient="auto"
          >
            <path d="M0 0.8 7 4 0 7.2z" className="fill-subtle-foreground/70" />
          </marker>
          <marker
            id="map-arrow-hot"
            viewBox="0 0 8 8"
            refX="7"
            refY="4"
            markerWidth="8"
            markerHeight="8"
            orient="auto"
          >
            <path d="M0 0.8 7 4 0 7.2z" className="fill-primary dark:fill-link" />
          </marker>
        </defs>
        <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
          {layout.layers.map((l) => (
            <text
              key={l.id}
              x={0}
              y={l.y - 14}
              fontSize={11}
              className="fill-subtle-foreground font-medium tracking-wide uppercase"
            >
              {t(`profile.map_layer_${l.id}` as MessageKey)}
            </text>
          ))}
          {layout.frames.map((f) => (
            <g key={f.id}>
              <rect
                x={f.x}
                y={f.y}
                width={f.w}
                height={f.h}
                rx={14}
                className="fill-card/70 stroke-border"
              />
              <text
                x={f.x + 16}
                y={f.y + 22}
                fontSize={12}
                className="fill-muted-foreground font-semibold"
              >
                {wrapLabel(f.label, 24, 1)[0]}
              </text>
            </g>
          ))}
          {layout.edges.map((e) => {
            const on = hot?.has(e) ?? false;
            const dim = hot !== null && !on;
            return (
              <path
                key={`${e.edge.from}>${e.edge.to}>${e.edge.kind}`}
                d={e.d}
                fill="none"
                strokeWidth={on ? 2.25 : 1.4 + Math.min(1.2, Math.log2(1 + e.edge.weight) * 0.25)}
                strokeDasharray={EDGE_DASH[e.edge.kind] || undefined}
                markerEnd={on ? "url(#map-arrow-hot)" : "url(#map-arrow)"}
                className={cn(
                  "transition-opacity",
                  on ? "stroke-primary dark:stroke-link" : EDGE_STYLE[e.edge.kind],
                  dim && "opacity-25",
                )}
              />
            );
          })}
          {layout.nodes.map((p) => {
            const n = p.node;
            const on = selected === n.id;
            const dim =
              hot !== null &&
              !on &&
              ![...hot].some((e) => e.edge.from === n.id || e.edge.to === n.id);
            const lines = wrapLabel(n.label, 22, 2);
            const sub =
              n.path && (n.kind === "module" || n.kind === "group")
                ? shortPath(n.path, 27)
                : t(`profile.node_kind_${n.kind}` as MessageKey);
            return (
              // biome-ignore lint/a11y/useSemanticElements: an SVG group cannot be a <button>
              <g
                key={n.id}
                data-node={n.id}
                transform={`translate(${p.x} ${p.y})`}
                tabIndex={0}
                role="button"
                aria-pressed={on}
                aria-label={`${n.label}, ${t(`profile.node_kind_${n.kind}` as MessageKey)}`}
                className={cn(
                  "group/n cursor-pointer outline-none transition-opacity",
                  dim && "opacity-35",
                )}
                onClick={() => {
                  if (wasDrag.current) {
                    wasDrag.current = false;
                    return;
                  }
                  onSelect(on ? null : n.id);
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    onSelect(on ? null : n.id);
                  }
                }}
              >
                <title>{n.label}</title>
                <rect
                  width={p.w}
                  height={p.h}
                  rx={10}
                  className={cn(
                    "fill-card stroke-border transition-colors group-hover/n:stroke-border-strong group-focus-visible/n:stroke-ring group-focus-visible/n:stroke-2",
                    on && "stroke-primary stroke-2 dark:stroke-link",
                  )}
                />
                <rect x={0} y={0} width={5} height={p.h} rx={2.5} className={KIND_BAR[n.kind]} />
                {lines.map((l, i) => (
                  <text
                    key={l}
                    x={18}
                    y={22 + i * 16}
                    fontSize={13}
                    className="fill-foreground font-semibold"
                  >
                    {l}
                  </text>
                ))}
                <text
                  x={18}
                  y={NODE_H - 12}
                  fontSize={11}
                  className={cn("fill-muted-foreground", n.path ? "font-mono" : "")}
                >
                  {sub}
                </text>
              </g>
            );
          })}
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
          onClick={() => setView(fitView(layout, size))}
        >
          <MaximizeIcon />
        </Button>
      </div>
      <Legend />
    </div>
  );
}

function Legend() {
  const { t } = useI18n();
  const items: [MapNodeKind, string][] = [
    ["module", "fill-primary dark:fill-link"],
    ["datastore", "fill-chart-2"],
    ["external_service", "fill-chart-3"],
    ["client", "fill-chart-4"],
  ];
  return (
    <ul
      aria-label={t("profile.legend_title")}
      className="absolute bottom-3 left-3 flex max-w-[calc(100%-1.5rem)] flex-wrap gap-x-3.5 gap-y-1 rounded-lg border border-border bg-card/95 px-3 py-1.5 text-xs text-muted-foreground shadow-sm backdrop-blur"
    >
      {items.map(([k, cls]) => (
        <li key={k} className="flex items-center gap-1.5">
          <svg viewBox="0 0 8 12" className="h-3 w-2" aria-hidden="true">
            <rect width="5" height="12" rx="2" className={cls} />
          </svg>
          {t(`profile.node_kind_${k}` as MessageKey)}
        </li>
      ))}
    </ul>
  );
}

function NodePanel({
  map,
  node,
  layer,
  repoUrl,
  commit,
  onSelect,
  onClose,
}: {
  map: ArchitectureMap;
  node: MapNode | null;
  layer: ProfileModelLayer | null;
  repoUrl: string;
  commit: string;
  onSelect: (id: string | null) => void;
  onClose: () => void;
}) {
  const { t } = useI18n();
  return (
    <aside
      aria-label={
        node ? t("profile.node_panel_aria", { name: node.label }) : t("profile.node_pick")
      }
      className="min-w-0 rounded-lg border border-border bg-card lg:absolute lg:top-3 lg:right-16 lg:bottom-3 lg:w-[21rem] lg:overflow-y-auto lg:shadow-lg"
      data-testid="node-panel"
    >
      {node ? (
        <div className="p-4">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <Badge tone="neutral">{t(`profile.node_kind_${node.kind}` as MessageKey)}</Badge>
              <h3 className="mt-1.5 text-[0.9375rem] leading-6 font-semibold break-words">
                {node.label}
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
            <NodeDetail
              map={map}
              node={node}
              layer={layer}
              repoUrl={repoUrl}
              commit={commit}
              onSelect={(id) => onSelect(id)}
            />
          </div>
        </div>
      ) : (
        <div className="flex h-full min-h-40 flex-col items-center justify-center gap-2 px-6 py-10 text-center">
          <NetworkIcon className="size-6 text-subtle-foreground" aria-hidden="true" />
          <p className="max-w-[16rem] text-[0.8125rem] text-muted-foreground text-pretty">
            {t("profile.node_pick")}
          </p>
        </div>
      )}
    </aside>
  );
}

/** The phone-friendly alternative: modules by component, each collapsible. */
function ModuleList({
  map,
  layer,
  repoUrl,
  commit,
  selected,
  onSelect,
}: {
  map: ArchitectureMap;
  layer: ProfileModelLayer | null;
  repoUrl: string;
  commit: string;
  selected: string | null;
  onSelect: (id: string | null) => void;
}) {
  const { t, formatNumber } = useI18n();
  const groups = moduleGroups(map);
  const sections: { key: string; title: string; nodes: MapNode[] }[] = [
    ...groups.map((g) => ({
      key: g.group?.id ?? "other",
      title: g.group?.label ?? t("profile.map_ungrouped"),
      nodes: g.modules,
    })),
    { key: "clients", title: t("profile.map_layer_clients"), nodes: outsideNodes(map, "client") },
    {
      key: "datastores",
      title: t("profile.node_kind_datastore"),
      nodes: outsideNodes(map, "datastore"),
    },
    {
      key: "services",
      title: t("profile.node_kind_external_service"),
      nodes: outsideNodes(map, "external_service"),
    },
  ].filter((s) => s.nodes.length > 0);
  return (
    <section className="flex flex-col gap-5" aria-label={t("profile.map_list_aria")}>
      {sections.map((s) => (
        <section key={s.key}>
          <h4 className="mb-2 text-xs font-semibold tracking-wide text-muted-foreground uppercase">
            {s.title}
          </h4>
          <ul className="divide-y divide-border overflow-hidden rounded-lg border border-border bg-card">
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
                      <span className="block text-sm font-medium break-words">{n.label}</span>
                      <span className="mt-0.5 block text-xs text-muted-foreground break-all">
                        {n.path ?? t(`profile.node_kind_${n.kind}` as MessageKey)}
                        {n.files > 0
                          ? ` · ${t("profile.node_n_files", { n: formatNumber(n.files) })}`
                          : ""}
                      </span>
                    </span>
                    <ChevronDownIcon
                      className="size-4 shrink-0 text-muted-foreground transition-transform group-open/m:rotate-180"
                      aria-hidden="true"
                    />
                  </summary>
                  <div className="border-t border-border bg-muted/20 px-4 py-4">
                    <NodeDetail
                      map={map}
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
  const layout = useMemo(() => layoutMap(map), [map]);
  const by = useMemo(() => nodeById(map), [map]);
  const [selected, setSelected] = useState<string | null>(null);
  const [mode, setMode] = useState<"diagram" | "list">("diagram");
  const node = selected ? (by.get(selected) ?? null) : null;
  const omitted = map.omitted.nodes + map.omitted.edges + map.omitted.routes;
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
            <div className={cn(mode === "diagram" ? "hidden md:block" : "hidden")}>
              {/* On wide screens the panel floats over the diagram, so the map keeps its size. */}
              <div className="relative flex flex-col gap-3">
                <Diagram layout={layout} selected={selected} onSelect={setSelected} />
                {node ? (
                  <NodePanel
                    map={map}
                    node={node}
                    layer={layer}
                    repoUrl={repoUrl}
                    commit={commit}
                    onSelect={setSelected}
                    onClose={() => setSelected(null)}
                  />
                ) : null}
              </div>
              <p className="mt-2 text-xs text-subtle-foreground">{t("profile.map_hint")}</p>
            </div>
            <div className={cn(mode === "diagram" ? "md:hidden" : "block")}>
              <ModuleList
                map={map}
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
