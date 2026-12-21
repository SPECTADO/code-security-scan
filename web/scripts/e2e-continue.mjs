// Headless walk through continuing an unfinished scan (ADR 0046, docs/design/stage2.md § 32.11)
// against the dev mock. Called by `e2e-cdp.mjs` with its helpers, as an administrator, after the
// scan screens. The mock seeds the project "Infrastructure" with one branch per state
// (mock/scans-findings.mjs, seedContinuation): eligible partial full and quick scans, a scan that
// was already continued with its finished continuation, a superseded one, one that is too old, a
// failed one without a plan, a failed one with a plan, a tools-only one and a used-up daily cap.

export async function runContinueScan(h) {
  const {
    BASE,
    step,
    shots,
    navigate,
    waitFor,
    clickText,
    clickSelector,
    evaluate,
    pathname,
    bodyText,
    setViewport,
    sleep,
  } = h;
  const has = (text) => async () => (await bodyText()).includes(text);
  let projectPath = "";
  const rows = () =>
    evaluate("document.querySelector('ul[aria-label=\"Scans\"]')?.innerText ?? ''");
  const noOverflowOnPhone = async (name) => {
    await setViewport("phone");
    await sleep(200);
    const over = await evaluate(
      "document.documentElement.scrollWidth - document.documentElement.clientWidth",
    );
    await setViewport("desktop");
    if (over > 1) throw new Error(`${name}: ${over}px of horizontal overflow at phone width`);
  };
  /** Clicks the nth enabled Continue button of the list rows (the DOM click reaches React). */
  const clickRowContinue = (n) =>
    evaluate(`(() => {
      const b = [...document.querySelectorAll("[data-testid=row-continue] button:not([disabled])")][${n}];
      if (!b) return false;
      b.scrollIntoView({ block: "center" });
      b.click();
      return true;
    })()`);
  const confirm = () =>
    evaluate(
      `(() => { const b = document.querySelector("[role=dialog] button[aria-busy]"); if (!b) return false; b.click(); return true; })()`,
    );

  await step("continue: the Infrastructure project is reached from the project list", async () => {
    await navigate(`${BASE}/projects`, "Infrastructure");
    await clickText("Infrastructure");
    await waitFor("project", async () => (await pathname()).startsWith("/projects/"));
    projectPath = await pathname();
    await navigate(`${BASE}${projectPath}/scans`, "Continue scan");
  });

  await step(
    "continue: list shows the action, the typed reasons and the chain markers",
    async () => {
      const text = await rows();
      for (const want of [
        "Continue scan",
        "This scan failed before it made a plan; there is nothing to continue.",
        "A newer scan finished since; continuing this older commit could undo its results.",
        "Scans can be continued for 14 days after they end.",
        "Continuation",
        "Continued",
      ]) {
        if (!text.includes(want)) throw new Error(`missing "${want}" in the list`);
      }
      const enabled = await evaluate(
        `document.querySelectorAll("[data-testid=row-continue] button:not([disabled])").length`,
      );
      if (enabled !== 3) throw new Error(`expected 3 enabled Continue buttons, got ${enabled}`);
      const tools = await evaluate(
        `[...document.querySelectorAll("ul[aria-label=Scans] li")].filter((li) => li.innerText.includes("Tools-only") && li.querySelector("[data-testid=row-continue]")).length`,
      );
      if (tools !== 0) throw new Error("a tools-only scan was offered Continue");
      await noOverflowOnPhone("continue list");
    },
  );
  await shots("continue-10-list");

  await step("continue: the overview offers Continue for the newest unfinished scan", async () => {
    await navigate(`${BASE}${projectPath}`, "Last scan");
    await waitFor("action", has("Continue scan"));
    await shots("continue-09-overview");
    await navigate(`${BASE}${projectPath}/scans`, "Continue scan");
  });

  await step(
    "continue: confirm dialog states commit, units, cap and the fresh ceiling",
    async () => {
      // rows in order: full (0), quick (1), feature export (2)
      if (!(await clickRowContinue(0))) throw new Error("no Continue button");
      await waitFor("dialog", has("Continue this scan?"));
      await waitFor("units", has("units done"));
      const text = await evaluate("document.querySelector('[role=dialog]').innerText");
      for (const want of [
        "Runs on the same commit",
        "of",
        "candidates waiting for the Critic",
        "administrators are not limited",
        "fresh cost ceiling",
        "earlier verdicts are judged again",
      ]) {
        if (!text.includes(want)) throw new Error(`missing "${want}" in the dialog`);
      }
    },
  );
  await shots("continue-11-dialog");

  const openRow = (needle) =>
    evaluate(`(() => {
      const li = [...document.querySelectorAll("ul[aria-label=Scans] li")].find((x) => x.innerText.includes(${JSON.stringify(needle)}));
      const a = li?.querySelector("a");
      if (!a) return false;
      a.click();
      return true;
    })()`);

  await step(
    "continue: a scan that cannot be continued shows its reason on the detail",
    async () => {
      await evaluate(`document.querySelector("[role=dialog] button[aria-label=Close]")?.click()`);
      await sleep(300);
      if (!(await openRow("Failed"))) throw new Error("no row");
      await waitFor("failed detail", has("Failed"));
      const text = await bodyText();
      if (!text.includes("This scan failed before it made a plan; there is nothing to continue."))
        throw new Error("reason missing on the detail");
      const disabled = await evaluate(
        `[...document.querySelectorAll("main button, button")].some((b) => b.innerText.includes("Continue scan") && b.disabled)`,
      );
      if (!disabled) throw new Error("the Continue button is not disabled");
      await noOverflowOnPhone("disabled detail");
    },
  );
  await shots("continue-11b-detail-disabled");

  await step(
    "continue: the detail of an eligible scan offers Continue and opens the dialog",
    async () => {
      await navigate(`${BASE}${projectPath}/scans`, "Continue scan");
      if (!(await openRow("Partial"))) throw new Error("no row");
      await waitFor("partial detail", has("This scan is partial"));
      const enabled = await evaluate(
        `[...document.querySelectorAll("button")].some((b) => b.innerText.includes("Continue scan") && !b.disabled)`,
      );
      if (!enabled) throw new Error("no enabled Continue button on the detail");
    },
  );
  await shots("continue-11c-detail-eligible");

  await step(
    "continue: confirming queues the continuation and opens it with its chain",
    async () => {
      await evaluate(
        `[...document.querySelectorAll("button")].find((b) => b.innerText.includes("Continue scan") && !b.disabled)?.click()`,
      );
      await waitFor("dialog", has("Continue this scan?"));
      await waitFor("units", has("units done"));
      if (!(await confirm())) throw new Error("no confirm button");
      await waitFor("detail", async () => /\/scans\/[0-9a-f-]{36}$/.test(await pathname()));
      await waitFor("chain", has("Continuation chain"));
      const text = await bodyText();
      for (const want of [
        "Continues the scan of",
        "Queued",
        "Totals over every scan of the chain",
      ]) {
        if (!text.includes(want)) throw new Error(`missing "${want}" on the continuation`);
      }
    },
  );

  await step("continue: the continuation finishes, the earlier scan links to it", async () => {
    await waitFor("completed", has("Completed"), 30000);
    await shots("continue-12-continuation");
    await clickSelector("[data-testid=chain-card] ul a");
    await waitFor("earlier scan", has("Continued by the scan of"));
    await waitFor("no continue action", async () => !(await bodyText()).includes("Continue scan"));
    await noOverflowOnPhone("earlier scan detail");
  });
  await shots("continue-13-earlier-scan");

  await step("continue: Not scanned of the earlier scan points to the continuation", async () => {
    await clickText("Show what was not scanned");
    await waitFor("note", has("Continued by a later scan"));
    await waitFor("link", has("Open the continuation"));
    await clickText("Open the continuation");
    await waitFor("back at the continuation", has("Continues the scan of"));
  });

  await step(
    "continue: the list marks both scans and the cap counts the continuation",
    async () => {
      await navigate(`${BASE}${projectPath}/scans`, "Continuation");
      const text = await rows();
      if (!text.includes("Continued")) throw new Error("no Continued marker");
      const enabled = await evaluate(
        `document.querySelectorAll("[data-testid=row-continue] button:not([disabled])").length`,
      );
      if (enabled !== 2) throw new Error(`expected 2 enabled Continue buttons now, got ${enabled}`);
    },
  );

  await step(
    "continue: the quick scan continuation opens its dialog without unit counts",
    async () => {
      if (!(await clickRowContinue(0))) throw new Error("no Continue button");
      await waitFor("dialog", has("Continue this scan?"));
      await waitFor("quick text", has("locations already judged are not paid for again"));
      await sleep(200);
      await evaluate(`document.querySelector("[role=dialog] button[aria-label=Close]")?.click()`);
    },
  );

  await step("continue (cs): Czech texts of the list and the dialog", async () => {
    await navigate(`${BASE}${projectPath}/scans`, "Continue scan");
    await clickSelector("header button[aria-label^='Language']");
    await clickSelector("[role=menuitemradio][lang=cs]");
    await waitFor("czech", has("Pokračovat ve skenu"));
    await clickRowContinue(0);
    await waitFor("dialog", has("Pokračovat v tomto skenu?"));
    await shots("continue-14-dialog-cs");
    await evaluate(`document.querySelector("[role=dialog] button[aria-label=Zavřít]")?.click()`);
    await sleep(300);
    await shots("continue-15-list-cs");
    await clickSelector("header button[aria-label^='Jazyk']");
    await clickSelector("[role=menuitemradio][lang=en]");
    await waitFor("english", has("Continue scan"));
  });
}
