import type { TmSection } from "@/api/types";
import type { MessageKey } from "@/i18n";

export const fieldLabel = (key: string) => `threat_model.field_${key}` as MessageKey;
export const valueLabel = (v: string) => `threat_model.value_${v}` as MessageKey;
export const sectionLabel = (s: TmSection) => `threat_model.section_${s}` as MessageKey;
