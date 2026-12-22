// Pure logic of the threat model screen (docs/design/stage2.md § 16, § 22): the section schema
// that drives the readable view, the editor and the diff, item ids, and change request helpers.

import type {
  ThreatModelContent,
  ThreatModelVersionSummary,
  TmItemChange,
  TmPatchOp,
  TmSection,
} from "@/api/types";

export type Item = Record<string, unknown> & { id: string };
export type FieldKind = "text" | "textarea" | "select" | "boolean" | "list";

export interface FieldDef {
  key: string;
  kind: FieldKind;
  options?: readonly string[];
  /** Part of the item's title in lists (first one found wins). */
  title?: boolean;
}

export interface SectionDef {
  section: TmSection;
  /** `application` is one object, not a list. */
  single?: boolean;
  /** Prefix of generated ids (`asset-1a2b3c4d`). */
  idPrefix: string;
  fields: readonly FieldDef[];
}

export const SECTION_DEFS: readonly SectionDef[] = [
  {
    section: "application",
    single: true,
    idPrefix: "app",
    fields: [
      { key: "type", kind: "text", title: true },
      { key: "purpose", kind: "textarea" },
    ],
  },
  {
    section: "assets",
    idPrefix: "asset",
    fields: [
      { key: "name", kind: "text", title: true },
      { key: "data_classes", kind: "list" },
      { key: "sensitivity", kind: "select", options: ["sensitive", "highly_sensitive"] },
    ],
  },
  {
    section: "trust_boundaries",
    idPrefix: "tb",
    fields: [{ key: "description", kind: "textarea", title: true }],
  },
  {
    section: "entry_surfaces",
    idPrefix: "entry",
    fields: [
      { key: "kind", kind: "text", title: true },
      { key: "description", kind: "textarea" },
      { key: "exposure", kind: "select", options: ["internet", "internal", "local"] },
    ],
  },
  {
    section: "roles",
    idPrefix: "role",
    fields: [
      { key: "name", kind: "text", title: true },
      { key: "privileged", kind: "boolean" },
    ],
  },
  {
    section: "attacker_profiles",
    idPrefix: "attacker",
    fields: [
      { key: "position", kind: "text", title: true },
      { key: "capabilities", kind: "list" },
      { key: "cannot", kind: "list" },
      { key: "entry_via", kind: "list" },
    ],
  },
  {
    section: "security_controls",
    idPrefix: "control",
    fields: [
      { key: "kind", kind: "text", title: true },
      { key: "description", kind: "textarea" },
      { key: "where", kind: "text" },
    ],
  },
  {
    section: "not_a_vulnerability",
    idPrefix: "nav",
    fields: [
      { key: "statement", kind: "textarea", title: true },
      { key: "scope", kind: "text" },
    ],
  },
  {
    section: "assumptions",
    idPrefix: "assume",
    fields: [{ key: "statement", kind: "textarea", title: true }],
  },
];

export const SECTIONS: readonly TmSection[] = SECTION_DEFS.map((d) => d.section);

/** Sections a resolver may propose changes to (§ 16.3). */
export const CHANGE_REQUEST_SECTIONS: readonly TmSection[] = [
  "not_a_vulnerability",
  "security_controls",
  "assets",
  "attacker_profiles",
  "assumptions",
];

export function defOf(section: TmSection): SectionDef {
  return SECTION_DEFS.find((d) => d.section === section) as SectionDef;
}

export function itemsOf(content: ThreatModelContent, section: TmSection): Item[] {
  if (section === "application") return [{ id: "application", ...content.application }];
  return content[section] as unknown as Item[];
}

export function newId(section: TmSection, rng: Crypto = crypto): string {
  const bytes = new Uint8Array(4);
  rng.getRandomValues(bytes);
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${defOf(section).idPrefix}-${hex}`;
}

export function emptyItem(section: TmSection, rng?: Crypto): Item {
  const item: Item = { id: newId(section, rng) };
  for (const f of defOf(section).fields)
    item[f.key] =
      f.kind === "list"
        ? []
        : f.kind === "boolean"
          ? false
          : f.kind === "select"
            ? (f.options?.[0] ?? "")
            : "";
  return item;
}

/** The first non-empty title field of an item, shortened for lists. */
export function itemTitle(section: TmSection, item: Record<string, unknown>): string {
  for (const f of defOf(section).fields) {
    if (!f.title) continue;
    const v = item[f.key];
    if (typeof v === "string" && v.trim()) return v.length > 140 ? `${v.slice(0, 139)}…` : v;
  }
  return String(item.id ?? "");
}

export function listToText(v: unknown): string {
  return Array.isArray(v) ? v.filter((x) => typeof x === "string").join("\n") : "";
}

export function textToList(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Field keys whose values differ between two versions of one item. */
export function changedFields(
  section: TmSection,
  before: Record<string, unknown> | null,
  after: Record<string, unknown> | null,
): string[] {
  if (!before || !after) return [];
  return defOf(section)
    .fields.filter(
      (f) => JSON.stringify(before[f.key] ?? null) !== JSON.stringify(after[f.key] ?? null),
    )
    .map((f) => f.key);
}

export interface DiffGroup {
  section: TmSection;
  changes: TmItemChange[];
}

/** Diff entries grouped by section in schema order. */
export function groupChanges(changes: readonly TmItemChange[]): DiffGroup[] {
  return SECTIONS.map((section) => ({
    section,
    changes: changes.filter((c) => c.section === section),
  })).filter((g) => g.changes.length > 0);
}

export function countChanges(changes: readonly TmItemChange[]) {
  return {
    added: changes.filter((c) => c.change === "added").length,
    removed: changes.filter((c) => c.change === "removed").length,
    changed: changes.filter((c) => c.change === "changed").length,
  };
}

/** Local checks before sending a threat model (the API validates against `threat_model.v1`). */
export function validateContent(content: ThreatModelContent): string[] {
  const problems: string[] = [];
  if (!content.application.type.trim() || !content.application.purpose.trim())
    problems.push("application");
  for (const d of SECTION_DEFS) {
    if (d.single) continue;
    const ids = new Set<string>();
    for (const item of itemsOf(content, d.section)) {
      if (ids.has(item.id)) problems.push(`${d.section}:duplicate`);
      ids.add(item.id);
      const empty = d.fields.some(
        (f) =>
          (f.kind === "text" || f.kind === "textarea") &&
          f.title &&
          !String(item[f.key] ?? "").trim(),
      );
      if (empty) problems.push(`${d.section}:empty`);
    }
  }
  return problems;
}

export function sameContent(a: ThreatModelContent, b: ThreatModelContent): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** The newest version waiting for a decision (`proposed`), if any. */
export function pendingProposal(
  versions: readonly ThreatModelVersionSummary[],
): ThreatModelVersionSummary | undefined {
  return [...versions]
    .filter((v) => v.status === "proposed")
    .sort((a, b) => b.version_no - a.version_no)[0];
}

export function currentApproved(
  versions: readonly ThreatModelVersionSummary[],
): ThreatModelVersionSummary | undefined {
  return [...versions]
    .filter((v) => v.status === "approved")
    .sort((a, b) => b.version_no - a.version_no)[0];
}

// --- change requests -------------------------------------------------------------------------

export type PatchDraft =
  | { op: "add"; section: TmSection; item: Item }
  | { op: "update"; section: TmSection; item: Item }
  | { op: "remove"; section: TmSection; itemId: string };

export function toPatchOp(d: PatchDraft): TmPatchOp {
  switch (d.op) {
    case "add":
      return { op: "add", section: d.section, item_id: null, item: d.item };
    case "update":
      return { op: "update", section: d.section, item_id: d.item.id, item: d.item };
    case "remove":
      return { op: "remove", section: d.section, item_id: d.itemId, item: null };
  }
}

/** A one-line description of an operation, resolved against the base content when possible. */
export function describeOp(
  op: TmPatchOp,
  base: ThreatModelContent | null,
): { op: TmPatchOp["op"]; section: TmSection; title: string } {
  let title = "";
  const item = op.item && typeof op.item === "object" ? (op.item as Record<string, unknown>) : null;
  if (item) title = itemTitle(op.section, item);
  else if (base && op.item_id) {
    const found = itemsOf(base, op.section).find((i) => i.id === op.item_id);
    title = found ? itemTitle(op.section, found) : (op.item_id ?? "");
  } else title = op.item_id ?? "";
  return { op: op.op, section: op.section, title };
}

/** The preliminary draft made from the profile (ADR 0050), when it is the version to show. */
export function isPreliminary(v: {
  status: ThreatModelVersionSummary["status"];
  origin: ThreatModelVersionSummary["origin"];
}): boolean {
  return v.status === "draft" && v.origin === "profile";
}

/** The newest preliminary draft of a version list. */
export function preliminaryDraft(
  versions: readonly ThreatModelVersionSummary[],
): ThreatModelVersionSummary | undefined {
  return [...versions].filter(isPreliminary).sort((a, b) => b.version_no - a.version_no)[0];
}
