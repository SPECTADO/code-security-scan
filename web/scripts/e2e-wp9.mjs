// Headless walk through the stage-2 administration screens (WP9) against the dev mock: LLM
// connectors and agent groups, global scan settings, project scanning settings with private
// registries, schedules and the threat model. Called by `e2e-cdp.mjs` with its helpers, as an
// administrator on the project "Payments API", after setup. The mock seeds the data
// (mock/stage2-admin.mjs).

export async function runAdminAndThreatModel(h, projectPath) {
  const {
    BASE,
    step,
    shots,
    navigate,
    waitFor,
    clickText,
    clickSelector,
    typeInto,
    evaluate,
    bodyText,
    setViewport,
    sleep,
  } = h;
  const has = (text) => async () => (await bodyText()).includes(text);
  const hasNot = (text) => async () => !(await bodyText()).includes(text);

  /** The page must not scroll sideways at phone width. */
  const noOverflowOnPhone = async (name) => {
    await setViewport("phone");
    await sleep(200);
    const over = await evaluate(
      "document.documentElement.scrollWidth - document.documentElement.clientWidth",
    );
    await setViewport("desktop");
    if (over > 1) throw new Error(`${name}: ${over}px of horizontal overflow at phone width`);
  };
  const want = async (...texts) => {
    const text = await bodyText();
    for (const t of texts) if (!text.includes(t)) throw new Error(`missing "${t}"`);
  };

  // --- LLM connectors ---------------------------------------------------------------------------

  await step("llm: connectors and models, key shown only as a hint", async () => {
    await navigate(`${BASE}/admin/llm`, "openrouter");
    await want("LLM connectors", "local-ollama", "Connection ok");
    if ((await bodyText()).includes("sk-or-v1")) throw new Error("the stored key is visible");
    await noOverflowOnPhone("llm connectors");
  });
  await shots("30-llm-connectors");

  await step("llm: the models of a connector with prices", async () => {
    await clickText("Models: 3");
    await waitFor("models", has("Claude Sonnet 4"));
    await want("GPT-5 mini", "Import prices");
    await noOverflowOnPhone("llm models");
  });
  await shots("30b-llm-models");

  await step("llm: create a connector; the key is never echoed back", async () => {
    await clickText("New connector");
    await waitFor("dialog", has("Create connector"));
    await typeInto("#lc-name", "e2e-endpoint");
    await typeInto("#lc-url", "https://llm.e2e.example/v1");
    await typeInto("#lc-key", "sk-e2e-secret-key-1234567890");
    const info = await evaluate(
      `(() => { const k = document.querySelector("#lc-key"); return { type: k.type, ac: k.getAttribute("autocomplete") }; })()`,
    );
    if (info.type !== "password" || info.ac !== "off")
      throw new Error(`key field: ${JSON.stringify(info)}`);
    await clickText("Create connector");
    await waitFor("created", has("e2e-endpoint"));
    await sleep(300);
    if ((await bodyText()).includes("sk-e2e-secret-key")) throw new Error("the key was echoed");
    await want("7890");
  });

  await step("llm: test a connection and see the result arrive through the event", async () => {
    await clickText("Test");
    await waitFor("running", has("Testing the connection"), 3000);
    await waitFor("result", hasNot("Testing the connection"), 8000);
    await want("Connection ok");
  });

  await step("llm: agent groups with the resolved configuration", async () => {
    await navigate(`${BASE}/admin/llm/groups`, "Agent groups");
    await want("Hunters", "Critic");
    await noOverflowOnPhone("agent groups");
  });
  await shots("31-llm-groups");

  // --- global scan settings ---------------------------------------------------------------------

  await step("scan settings: edit the cost ceiling and save", async () => {
    await navigate(`${BASE}/admin/scan-settings`, "Scan settings");
    await typeInto("#ss-cost_ceiling", "25");
    await clickText("Save changes");
    await waitFor("saved", has("Settings saved."));
    await noOverflowOnPhone("scan settings");
  });
  await shots("32-scan-settings");

  await step("scan settings: an out-of-range value is refused before sending", async () => {
    await typeInto("#ss-critic_reserve_pct", "150");
    await clickText("Save changes");
    await waitFor("range error", has("allowed range"));
    await navigate(`${BASE}/admin/scan-settings`, "Scan settings");
  });

  // --- project scanning -------------------------------------------------------------------------

  await step(
    "project scanning: configuration, registries with write-only token, model overrides",
    async () => {
      await navigate(`${BASE}${projectPath}/settings/scanning`, "Private registries");
      await want("Submodules", "Verdict cache", "npm.acme.example");
      if ((await bodyText()).includes("npm_mock_token")) throw new Error("registry token visible");
      await noOverflowOnPhone("project scanning");
    },
  );
  await shots("33-project-scanning");

  await step("project scanning: add a registry", async () => {
    await clickText("Add registry");
    await waitFor("dialog", has("Add a private registry"));
    await typeInto("#reg-url", "https://registry.e2e.example/");
    await typeInto("#reg-scope", "@e2e");
    await typeInto("#reg-token", "tok-e2e-secret-abcdef");
    await clickText("Save changes");
    await waitFor("saved", has("Registry saved."));
    if ((await bodyText()).includes("tok-e2e-secret")) throw new Error("registry token echoed");
  });

  await step("project schedules: list with next runs, add one", async () => {
    await navigate(`${BASE}${projectPath}/settings/schedules`, "Schedules");
    await want("Europe/Prague");
    await clickText("Add schedule");
    await waitFor("dialog", has("New schedule"));
    await shots("34-project-schedule-dialog");
    await clickSelector("input[name='schedule-kind'][value='quick']");
    // The frame of a dialog never scrolls, only its body (a programmatic scroll cut the header off).
    const top = await evaluate("document.querySelector('[role=dialog]').scrollTop");
    if (top !== 0) throw new Error(`the dialog frame scrolled by ${top}px`);
    await shots("34b-project-schedule-dialog-quick");
    await clickText("Save changes");
    await waitFor("saved", has("Schedule saved."));
    await want("Quick scan");
    await noOverflowOnPhone("schedules");
  });
  await shots("35-project-schedules");

  // --- threat model -----------------------------------------------------------------------------

  await step("threat model: proposal diff, change requests, versions", async () => {
    await navigate(`${BASE}${projectPath}/threat-model`, "Proposed changes");
    await want("Change requests", "Versions", "Webhook");
    await noOverflowOnPhone("threat model");
  });
  await shots("36-threat-model");

  await step("threat model: approve the proposal", async () => {
    await clickText("Approve");
    await waitFor("confirm", has("Approve this version?"));
    await clickText("Approve");
    await waitFor("toast", has("Version approved."));
    await waitFor("banner gone", hasNot("Proposed changes"));
  });
  await shots("37-threat-model-approved");
}
