import { PlusIcon, Trash2Icon } from "lucide-react";
import type { ThreatModelContent, TmSection } from "@/api/types";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input, NativeSelect, Textarea } from "@/components/ui/input";
import { SwitchField } from "@/components/ui/switch";
import { useI18n } from "@/i18n";
import { fieldLabel, sectionLabel, valueLabel } from "./labels";
import {
  defOf,
  emptyItem,
  type Item,
  itemsOf,
  itemTitle,
  listToText,
  SECTION_DEFS,
  textToList,
} from "./logic";

/** The form fields of one item, driven by the section schema. */
export function ItemFields({
  section,
  item,
  onChange,
  idPrefix,
}: {
  section: TmSection;
  item: Record<string, unknown>;
  onChange: (next: Record<string, unknown>) => void;
  idPrefix: string;
}) {
  const { t } = useI18n();
  const set = (key: string, v: unknown) => onChange({ ...item, [key]: v });
  return (
    <div className="flex flex-col gap-3">
      {defOf(section).fields.map((f) => {
        const id = `${idPrefix}-${f.key}`;
        const label = t(fieldLabel(f.key));
        switch (f.kind) {
          case "boolean":
            return (
              <SwitchField
                key={f.key}
                id={id}
                label={label}
                checked={item[f.key] === true}
                onCheckedChange={(v) => set(f.key, v)}
              />
            );
          case "select":
            return (
              <Field key={f.key} id={id} label={label}>
                <NativeSelect
                  id={id}
                  value={String(item[f.key] ?? "")}
                  onChange={(e) => set(f.key, e.target.value)}
                >
                  {f.options?.map((o) => (
                    <option key={o} value={o}>
                      {t(valueLabel(o))}
                    </option>
                  ))}
                </NativeSelect>
              </Field>
            );
          case "list":
            return (
              <Field key={f.key} id={id} label={label} help={t("threat_model.list_help")}>
                <Textarea
                  maxLength={2000}
                  id={id}
                  rows={3}
                  autoComplete="off"
                  value={listToText(item[f.key])}
                  onChange={(e) => set(f.key, textToList(e.target.value))}
                />
              </Field>
            );
          case "textarea":
            return (
              <Field key={f.key} id={id} label={label}>
                <Textarea
                  maxLength={2000}
                  id={id}
                  rows={3}
                  autoComplete="off"
                  value={String(item[f.key] ?? "")}
                  onChange={(e) => set(f.key, e.target.value)}
                />
              </Field>
            );
          default:
            return (
              <Field key={f.key} id={id} label={label}>
                <Input
                  maxLength={2000}
                  id={id}
                  autoComplete="off"
                  value={String(item[f.key] ?? "")}
                  onChange={(e) => set(f.key, e.target.value)}
                />
              </Field>
            );
        }
      })}
    </div>
  );
}

/** Editor of a whole threat model: every section with add/remove of items. */
export function ContentEditor({
  value,
  onChange,
}: {
  value: ThreatModelContent;
  onChange: (next: ThreatModelContent) => void;
}) {
  const { t } = useI18n();
  const replace = (section: TmSection, items: Item[]) =>
    onChange({ ...value, [section]: items } as ThreatModelContent);
  return (
    <div className="flex flex-col gap-6">
      {SECTION_DEFS.map((d) => {
        if (d.single)
          return (
            <fieldset key={d.section} className="flex flex-col gap-3">
              <legend className="mb-1 text-sm font-semibold">{t(sectionLabel(d.section))}</legend>
              <ItemFields
                section="application"
                item={value.application as unknown as Record<string, unknown>}
                onChange={(n) =>
                  onChange({
                    ...value,
                    application: n as unknown as ThreatModelContent["application"],
                  })
                }
                idPrefix="tme-application"
              />
            </fieldset>
          );
        const items = itemsOf(value, d.section);
        return (
          <fieldset key={d.section} className="flex flex-col gap-3">
            <legend className="mb-1 flex w-full items-center justify-between gap-2 text-sm font-semibold">
              <span>
                {t(sectionLabel(d.section))}{" "}
                <span className="font-normal text-muted-foreground tabular-nums">
                  ({items.length})
                </span>
              </span>
            </legend>
            {items.map((item, i) => (
              <div key={item.id} className="rounded-lg border border-border p-3">
                <div className="mb-2 flex items-center justify-between gap-2">
                  <p className="min-w-0 truncate text-[0.8125rem] font-medium">
                    {itemTitle(d.section, item) || t("threat_model.new_item")}
                  </p>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    className="size-9 sm:size-8"
                    onClick={() =>
                      replace(
                        d.section,
                        items.filter((x) => x.id !== item.id),
                      )
                    }
                    aria-label={t("threat_model.remove_item", {
                      name: itemTitle(d.section, item) || t(sectionLabel(d.section)),
                    })}
                  >
                    <Trash2Icon />
                  </Button>
                </div>
                <ItemFields
                  section={d.section}
                  item={item}
                  idPrefix={`tme-${d.section}-${i}`}
                  onChange={(n) =>
                    replace(
                      d.section,
                      items.map((x) => (x.id === item.id ? (n as Item) : x)),
                    )
                  }
                />
              </div>
            ))}
            <div>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => replace(d.section, [...items, emptyItem(d.section)])}
              >
                <PlusIcon /> {t("threat_model.add_item")}
              </Button>
            </div>
          </fieldset>
        );
      })}
    </div>
  );
}
