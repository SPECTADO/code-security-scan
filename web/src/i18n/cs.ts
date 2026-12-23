import type { Dictionary } from "./en";
import { access } from "./messages/cs/access";
import { account } from "./messages/cs/account";
import { admin } from "./messages/cs/admin";
import { auth } from "./messages/cs/auth";
import { common } from "./messages/cs/common";
import { findings } from "./messages/cs/findings";
import { llm } from "./messages/cs/llm";
import { llma } from "./messages/cs/llma";
import { llmx } from "./messages/cs/llmx";
import { planned } from "./messages/cs/planned";
import { profile } from "./messages/cs/profile";
import { projects } from "./messages/cs/projects";
import { scanSettings } from "./messages/cs/scanSettings";
import { scans } from "./messages/cs/scans";
import { targeted } from "./messages/cs/targeted";
import { threatModel } from "./messages/cs/threatModel";

// Czech texts, aggregated from `messages/cs/`. Typed against en.ts: a missing key is a compile
// error here, a missing or extra key per namespace in the namespace file.
export const cs: Dictionary = {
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
};
