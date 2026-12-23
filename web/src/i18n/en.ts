// Source dictionary, aggregated from the namespace files under `messages/en/` (one per feature
// area; a feature work package owns its namespace file). Keys are flat and globally unique; each
// `messages/cs/<ns>.ts` must provide exactly the keys of its English namespace (compile-time
// check). Placeholders use `{name}`.

import { access } from "./messages/en/access";
import { account } from "./messages/en/account";
import { admin } from "./messages/en/admin";
import { auth } from "./messages/en/auth";
import { common } from "./messages/en/common";
import { findings } from "./messages/en/findings";
import { llm } from "./messages/en/llm";
import { llma } from "./messages/en/llma";
import { llmx } from "./messages/en/llmx";
import { planned } from "./messages/en/planned";
import { profile } from "./messages/en/profile";
import { projects } from "./messages/en/projects";
import { scanSettings } from "./messages/en/scanSettings";
import { scans } from "./messages/en/scans";
import { targeted } from "./messages/en/targeted";
import { threatModel } from "./messages/en/threatModel";

export const en = {
  ...common,
  ...access,
  ...auth,
  ...account,
  ...admin,
  ...projects,
  ...planned,
  ...llm,
  ...llma,
  ...llmx,
  ...scanSettings,
  ...scans,
  ...findings,
  ...targeted,
  ...threatModel,
  ...profile,
} as const;

export type MessageKey = keyof typeof en;
export type Dictionary = Record<MessageKey, string>;
