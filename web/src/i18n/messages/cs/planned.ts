import type { planned as en } from "../en/planned";

// Czech texts, namespace `planned`. Typed against the English namespace: a missing or extra key is a
// compile error.
export const planned: Record<keyof typeof en, string> = {
  "planned.title": "Připravujeme ve 2. etapě",
  "planned.text": "Tato obrazovka patří k vydání se skenováním a zatím není k dispozici.",
};
