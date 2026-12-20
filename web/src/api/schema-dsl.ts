// The description language of `schema.ts` and `schema.stage2.ts`: schemas of the wire types as
// data. Only tests import these modules (see `schema.ts`).

export type SchemaKind =
  | "string"
  | "number"
  | "boolean"
  | "unknown"
  | "literal"
  | "enum"
  | "array"
  | "object"
  | "union"
  | "none";

export interface Schema<TValue> {
  readonly kind: SchemaKind;
  /** Rust type name (objects, enums, unions); the fixture is keyed by it. */
  readonly name?: string;
  /** Enum values, or the single value of a literal. */
  readonly values?: readonly string[];
  readonly of?: AnySchema;
  readonly fields?: Readonly<Record<string, AnyField>>;
  /** Unions: the tag key and one object schema per tag value. */
  readonly tag?: string;
  readonly variants?: Readonly<Record<string, AnySchema>>;
  /** Phantom, never set: ties the description to its TypeScript type (invariant). */
  readonly _type?: (v: TValue) => TValue;
}

// biome-ignore lint/suspicious/noExplicitAny: the erased form of every schema
export type AnySchema = Schema<any>;

export interface Field<TValue, O extends boolean, N extends boolean> {
  readonly schema: Schema<TValue>;
  readonly optional: O;
  readonly nullable: N;
}
// biome-ignore lint/suspicious/noExplicitAny: the erased form of every field
export type AnyField = Field<any, boolean, boolean>;

export type Infer<S> = S extends Schema<infer V> ? V : never;

export type Simplify<O> = { [K in keyof O]: O[K] };
export type FieldType<F> =
  F extends Field<infer V, boolean, infer N> ? (N extends true ? V | null : V) : never;
export type RequiredKeys<F> = {
  [K in keyof F]: F[K] extends { optional: false } ? K : never;
}[keyof F];
export type OptionalKeys<F> = {
  [K in keyof F]: F[K] extends { optional: true } ? K : never;
}[keyof F];
export type ObjectOf<F> = Simplify<
  { [K in RequiredKeys<F>]: FieldType<F[K]> } & { [K in OptionalKeys<F>]?: FieldType<F[K]> }
>;

export const str: Schema<string> = { kind: "string" };
export const num: Schema<number> = { kind: "number" };
export const bool: Schema<boolean> = { kind: "boolean" };
export const json: Schema<unknown> = { kind: "unknown" };

export function lit<const V extends string>(value: V): Schema<V> {
  return { kind: "literal", values: [value] };
}
export function enumOf<const V extends readonly string[]>(
  name: string,
  values: V,
): Schema<V[number]> {
  return { kind: "enum", name, values };
}
export function arrayOf<V>(of: Schema<V>): Schema<V[]> {
  return { kind: "array", of };
}
export function obj<F extends Record<string, AnyField>>(
  name: string,
  fields: F,
): Schema<ObjectOf<F>> {
  return { kind: "object", name, fields };
}
export function union<V extends Record<string, AnySchema>>(
  name: string,
  tag: string,
  variants: V,
): Schema<Infer<V[keyof V]>> {
  return { kind: "union", name, tag, variants };
}
export const noParams: Schema<Record<string, never> | undefined> = {
  kind: "none",
  name: "NoParams",
};

/** Required, never `null`. */
export function req<V>(schema: Schema<V>): Field<V, false, false> {
  return { schema, optional: false, nullable: false };
}
/** Required, may be `null` (a Rust `Option` that is always serialised). */
export function nul<V>(schema: Schema<V>): Field<V, false, true> {
  return { schema, optional: false, nullable: true };
}
/** May be absent (skipped when empty, or defaulted on input). */
export function opt<V>(schema: Schema<V>): Field<V, true, false> {
  return { schema, optional: true, nullable: false };
}
/** May be absent or `null` (input `Option` with a default; PATCH fields that can be cleared). */
export function optNul<V>(schema: Schema<V>): Field<V, true, true> {
  return { schema, optional: true, nullable: true };
}

/** The fixture name of a schema: Rust type name, `X[]` for arrays. */
export function schemaName(s: AnySchema): string {
  if (s.kind === "array" && s.of) return `${schemaName(s.of)}[]`;
  return s.name ?? s.kind;
}

/** `Page<T>`: offset pagination wrapper. */
export function page<V>(item: Schema<V>) {
  return obj(`Page<${schemaName(item)}>`, {
    items: req(arrayOf(item)),
    page: req(num),
    per_page: req(num),
    total: req(num),
  });
}
