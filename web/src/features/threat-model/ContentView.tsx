import { MinusIcon, PencilIcon, PlusIcon } from "lucide-react";
import type { ReactNode } from "react";
import type { ThreatModelContent, TmChangeKind, TmItemChange, TmSection } from "@/api/types";
import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { type MessageKey, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { fieldLabel, sectionLabel, valueLabel } from "./labels";
import {
  changedFields,
  countChanges,
  defOf,
  groupChanges,
  itemsOf,
  itemTitle,
  SECTION_DEFS,
} from "./logic";

function FieldValue({ kind, value }: { kind: string; value: unknown }) {
  const { t } = useI18n();
  if (kind === "list") {
    const list = Array.isArray(value) ? (value as string[]) : [];
    return list.length === 0 ? (
      <span className="text-subtle-foreground">{t("common.none")}</span>
    ) : (
      <ul className="flex flex-wrap gap-1">
        {list.map((v) => (
          <li key={v} className="rounded bg-muted px-1.5 py-0.5 text-xs">
            {v}
          </li>
        ))}
      </ul>
    );
  }
  if (kind === "boolean") return value ? t("threat_model.yes") : t("threat_model.no");
  if (kind === "select") return <>{t(valueLabel(String(value ?? "")))}</>;
  const text = String(value ?? "");
  return text || <span className="text-subtle-foreground">{t("common.none")}</span>;
}

/** Definition list of one item's fields; `mark` highlights changed fields in a diff. */
export function ItemFieldsView({
  section,
  item,
  mark,
}: {
  section: TmSection;
  item: Record<string, unknown>;
  mark?: string[];
}) {
  const { t } = useI18n();
  return (
    <dl className="grid gap-x-4 gap-y-1.5 text-[0.8125rem] sm:grid-cols-[9rem_1fr]">
      {defOf(section).fields.map((f) => (
        <div key={f.key} className="contents">
          <dt className="text-muted-foreground">{t(fieldLabel(f.key))}</dt>
          <dd
            className={cn(
              "min-w-0 break-words",
              mark?.includes(f.key) &&
                "rounded bg-state-warn/10 px-1 -mx-1 ring-1 ring-state-warn/30",
            )}
          >
            <FieldValue kind={f.kind} value={item[f.key]} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

/** The readable threat model: one section per kind, items as small cards. */
export function ContentView({ content }: { content: ThreatModelContent }) {
  const { t } = useI18n();
  return (
    <div className="flex flex-col gap-6">
      {SECTION_DEFS.map((d) => {
        const items = itemsOf(content, d.section);
        return (
          <section key={d.section} aria-labelledby={`tm-sec-${d.section}`}>
            <h3
              id={`tm-sec-${d.section}`}
              className="mb-2 flex items-center gap-2 text-sm font-semibold"
            >
              {t(sectionLabel(d.section))}
              {!d.single ? (
                <span className="rounded-full bg-muted px-1.5 text-[0.6875rem] leading-[1.125rem] font-semibold text-muted-foreground tabular-nums">
                  {items.length}
                </span>
              ) : null}
            </h3>
            {items.length === 0 ? (
              <p className="text-[0.8125rem] text-subtle-foreground">
                {t("threat_model.section_empty")}
              </p>
            ) : (
              <ul className="grid gap-2 lg:grid-cols-2">
                {items.map((item) => (
                  <li key={item.id} className="rounded-lg border border-border bg-card p-3">
                    {!d.single ? (
                      <p className="mb-1.5 text-sm font-medium">{itemTitle(d.section, item)}</p>
                    ) : null}
                    <ItemFieldsView section={d.section} item={item} />
                  </li>
                ))}
              </ul>
            )}
          </section>
        );
      })}
    </div>
  );
}

const KIND_META: Record<
  TmChangeKind,
  { Icon: typeof PlusIcon; tone: "ok" | "error" | "warn"; box: string }
> = {
  added: { Icon: PlusIcon, tone: "ok", box: "border-state-ok/40" },
  removed: { Icon: MinusIcon, tone: "error", box: "border-state-error/40" },
  changed: { Icon: PencilIcon, tone: "warn", box: "border-state-warn/40" },
};

function asRecord(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" ? (v as Record<string, unknown>) : null;
}

function ChangeItem({ c }: { c: TmItemChange }) {
  const { t } = useI18n();
  const meta = KIND_META[c.change];
  const before = asRecord(c.before);
  const after = asRecord(c.after);
  const mark = changedFields(c.section, before, after);
  const title = itemTitle(c.section, after ?? before ?? { id: c.item_id });
  const side = (
    label: string,
    item: Record<string, unknown> | null,
    markFields?: string[],
  ): ReactNode => (
    <div className="min-w-0 rounded-md bg-muted/40 p-2.5">
      <p className="mb-1.5 text-xs font-medium text-subtle-foreground">{label}</p>
      {item ? <ItemFieldsView section={c.section} item={item} mark={markFields} /> : null}
    </div>
  );
  return (
    <li className={cn("rounded-lg border bg-card p-3", meta.box)} data-change={c.change}>
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <Badge tone={meta.tone}>
          <meta.Icon aria-hidden="true" /> {t(`threat_model.change_${c.change}` as MessageKey)}
        </Badge>
        <p className="min-w-0 flex-1 truncate text-sm font-medium">{title}</p>
      </div>
      {c.change === "changed" ? (
        <div className="grid gap-2 md:grid-cols-2">
          {side(t("threat_model.before"), before, mark)}
          {side(t("threat_model.after"), after, mark)}
        </div>
      ) : (
        side(
          t(c.change === "added" ? "threat_model.after" : "threat_model.before"),
          after ?? before,
        )
      )}
    </li>
  );
}

/** Structural diff between two versions, grouped by section; side by side from `md`. */
export function DiffView({ changes }: { changes: readonly TmItemChange[] }) {
  const { t } = useI18n();
  const groups = groupChanges(changes);
  const n = countChanges(changes);
  if (changes.length === 0)
    return <p className="text-sm text-muted-foreground">{t("threat_model.no_changes")}</p>;
  return (
    <div className="flex flex-col gap-5">
      <p className="text-[0.8125rem] text-muted-foreground" data-testid="diff-summary">
        {t("threat_model.diff_summary", { added: n.added, removed: n.removed, changed: n.changed })}
      </p>
      {groups.map((g) => (
        <section key={g.section} aria-labelledby={`tm-diff-${g.section}`}>
          <h4 id={`tm-diff-${g.section}`} className="mb-2 text-sm font-semibold">
            {t(sectionLabel(g.section))}
          </h4>
          <ul className="flex flex-col gap-2">
            {g.changes.map((c) => (
              <ChangeItem key={`${c.section}-${c.item_id}-${c.change}`} c={c} />
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}

export function CardSection({ children, className }: { children: ReactNode; className?: string }) {
  return <Card className={cn("p-5", className)}>{children}</Card>;
}
