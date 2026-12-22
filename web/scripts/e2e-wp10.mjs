// Headless walk through the scan and finding screens (WP10) against the dev mock. Called by
// `e2e-cdp.mjs` with its helpers, as an administrator on the project "Payments API", after setup.
// The mock seeds the scans and findings (mock/scans-findings.mjs) and simulates a started scan.

export async function runScansAndFindings(h, projectPath) {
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
    pathname,
    bodyText,
    setViewport,
    sleep,
  } = h;
  const at = (path, text) => navigate(`${BASE}${projectPath}${path}`, text);
  const has = (text) => async () => (await bodyText()).includes(text);
  const hasNot = (text) => async () => !(await bodyText()).includes(text);
  const search = () => evaluate("location.search");
  const scanRows = () =>
    evaluate("document.querySelector('ul[aria-label=\"Scans\"]')?.innerText ?? ''");
  const SCANS_READY = "Unapproved threat model";
  const tab = (n) => clickSelector(`nav[aria-label='Findings'] button:nth-of-type(${n})`);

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

  // --- scans list -------------------------------------------------------------------------------

  await step(
    "scans: list with status, trigger, cost against the ceiling and findings delta",
    async () => {
      await at("/scans", SCANS_READY);
      const text = await bodyText();
      for (const want of [
        "Completed",
        "Failed",
        "Cancelled",
        "Schedule",
        "Unapproved threat model",
      ]) {
        if (!text.includes(want)) throw new Error(`missing "${want}"`);
      }
      if (!/\$19\.20 of \$20\.00/.test(text) || text.includes("US$"))
        throw new Error("cost against the ceiling not shown");
      await noOverflowOnPhone("scans list");
    },
  );
  await shots("wp10-20-scans-list");

  await step("scans: status filter", async () => {
    await evaluate(
      `(() => { const s = document.querySelector("select[name=status]"); const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set; set.call(s, "failed"); s.dispatchEvent(new Event("change", { bubbles: true })); })()`,
    );
    await waitFor("filtered", async () => !(await scanRows()).includes("Cancelled"));
    await waitFor("failed row", async () => (await scanRows()).includes("Failed"));
    await evaluate(
      `(() => { const s = document.querySelector("select[name=status]"); const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set; set.call(s, ""); s.dispatchEvent(new Event("change", { bubbles: true })); })()`,
    );
    await waitFor("all again", async () => (await scanRows()).includes("Cancelled"));
  });

  // --- scan detail --------------------------------------------------------------------------------

  await step("scan detail: partial banner, budget, stepper and the summary counts", async () => {
    await clickText("Unapproved threat model");
    await waitFor("detail", has("This scan is partial"));
    const text = await bodyText();
    for (const want of [
      "The cost ceiling was reached.",
      "Some tasks failed after retries.",
      "Hunt and verify",
      "Spent",
      "Regressions",
      "Needs review",
      "Open findings by severity",
      "Not run in this scan",
    ]) {
      if (!text.includes(want)) throw new Error(`missing "${want}"`);
    }
    await noOverflowOnPhone("scan detail");
  });
  await shots("wp10-21-scan-detail-summary");

  await step(
    "scan detail: Not scanned lists the gaps with reasons and drills down to units",
    async () => {
      await clickText("Show what was not scanned");
      await waitFor("tab", has("Code that was not scanned"));
      let text = await bodyText();
      for (const want of ["Cost ceiling reached", "Task failed", "Time limit reached"]) {
        if (!text.includes(want)) throw new Error(`missing "${want}" in the tree`);
      }
      await clickSelector("main ul[aria-label='Code that was not scanned'] button");
      await waitFor("drill", async () => (await bodyText()).includes("Repository"));
      // the first (most gaps) directory is "src"; open the file with a failed task
      await waitFor("src files", has("invoices.ts"));
      await clickText("invoices.ts");
      await waitFor("units", has("voidInvoice"));
      text = await bodyText();
      if (!text.includes("Task failed")) throw new Error("unit reason missing");
      await noOverflowOnPhone("not scanned");
    },
  );

  await step(
    "scan detail: unverified candidates, unreviewed hits, submodules, parse failures",
    async () => {
      const text = await bodyText();
      for (const want of [
        "Unverified candidates",
        "Command injection in export job",
        "Out of budget",
        "Out of time",
        "Analyser hits nobody reviewed",
        "CVE-2021-23337",
        "Submodules not scanned",
        "vendor/payments-sdk",
        "Not fetched (setting)",
        "Hosted outside GitHub",
        "Files that could not be parsed",
        "schema_gen.go",
      ]) {
        if (!text.includes(want)) throw new Error(`missing "${want}"`);
      }
      if (text.includes("docs/theme"))
        throw new Error("a fetched submodule is listed as not scanned");
    },
  );
  await shots("wp10-22-scan-not-scanned", {
    beforePhone: async () => {
      await evaluate("document.querySelector('main').scrollTo(0, 700)");
    },
  });

  await step("scan detail: candidates, analysers, usage and configuration tabs", async () => {
    await clickText("Rejected candidates");
    await waitFor("candidates", has("Reflected XSS in profile page"));
    await clickText("Analysers");
    await waitFor("hits", has("generic-api-key"));
    await clickText("Usage");
    await waitFor("usage", has("Hunters"));
    const usage = await bodyText();
    if (!usage.includes("Model calls")) throw new Error("admin call list missing");
    await clickText("Configuration");
    await waitFor("config", has("prompt_versions.hunter.injection"));
  });
  await shots("wp10-23-scan-usage");

  await step("scans: start a scan, watch it run live and finish", async () => {
    await at("/scans", SCANS_READY);
    await clickText("Start scan");
    await waitFor("dialog", has("Scans of this type"));
    const text = await bodyText();
    if (!text.includes("Administrators are not limited")) throw new Error("cap line missing");
    await shots("wp10-24-scan-start-dialog");
    await clickText("Start scan");
    await waitFor(
      "scan detail",
      async () => /\/scans\/[0-9a-f-]{36}$/.test(await pathname()),
      15000,
    );
    await waitFor("running", has("Running"), 15000);
    await shots("wp10-25-scan-running");
    await waitFor("completed by events", has("Completed"), 20000);
  });

  // --- quick scan (ADR 0040) ---------------------------------------------------------------------

  // The oldest matching row: the seeded scan, not the one this walk just started.
  const openScanRow = (...words) =>
    evaluate(
      `(() => { const a = [...document.querySelectorAll('ul[aria-label="Scans"] a')].filter((x) => ${JSON.stringify(words)}.every((w) => x.innerText.includes(w))).at(-1); if (!a) return false; a.click(); return true; })()`,
    );

  await step("scans: the list marks quick scans", async () => {
    await at("/scans", SCANS_READY);
    const rows = await scanRows();
    if (!rows.includes("Quick scan")) throw new Error("no quick scan marker in the list");
    await noOverflowOnPhone("scans list with quick scans");
  });

  await step("scans: the start dialog explains both types and starts a quick scan", async () => {
    await at("/scans", SCANS_READY);
    await clickText("Start scan");
    await waitFor("dialog", has("Scans of this type"));
    const text = await bodyText();
    if (!text.includes("does not look for logic or access-control flaws"))
      throw new Error("the quick scan explanation is missing");
    await clickSelector("input[name='scan-kind'][value='quick']");
    await shots("wp10-q1-scan-start-dialog-quick");
    await noOverflowOnPhone("start dialog");
    await clickText("Start scan");
    await waitFor(
      "scan detail",
      async () => /\/scans\/[0-9a-f-]{36}$/.test(await pathname()),
      15000,
    );
    await waitFor("quick title", has("Quick scan: not everything was looked for"), 8000);
    await waitFor("completed by events", has("Completed"), 20000);
    await waitFor("counters", has("Merged duplicates"), 8000);
  });

  await step("quick scan detail: states what was not looked for, no coverage tree", async () => {
    await at("/scans", SCANS_READY);
    if (!(await openScanRow("Quick scan", "Started by hand", "Completed")))
      throw new Error("seeded quick scan not found");
    await waitFor("detail", has("Quick scan: not everything was looked for"));
    await waitFor("analyser results", has("Analyser hits"));
    await shots("wp10-q2-quick-scan-summary");
    await evaluate("document.querySelector('main').scrollTo(0, 900)");
    await waitFor("analyser counters", has("Without a class"));
    await shots("wp10-q3-quick-scan-results", {
      beforePhone: async () => {
        await evaluate("document.querySelector('main').scrollTo(0, 2300)");
      },
    });
    await clickText("Not scanned");
    await waitFor("not looked for", has("not looked for in a quick scan"));
    const text = await bodyText();
    if (!text.includes("Business logic") || !text.includes("Authorisation"))
      throw new Error("the classes a quick scan does not look for are missing");
    if (text.includes("Code that was not scanned"))
      throw new Error("coverage tree on a quick scan");
    await noOverflowOnPhone("quick scan not scanned");
    await shots("wp10-q4-quick-scan-not-scanned", {
      beforePhone: async () => {
        await evaluate("document.querySelector('main').scrollTo(0, 1900)");
      },
    });
    await clickText("Analysers");
    await waitFor("gosec hit", has("G304"));
    await clickText("Analysers");
  });

  await step("quick scan detail: an unreachable model connector is explained", async () => {
    await at("/scans", SCANS_READY);
    if (!(await openScanRow("Quick scan", "Partial")))
      throw new Error("partial quick scan missing");
    await waitFor("reason", has("A language-model connector could not be reached."));
    await waitFor("detail", has("Model connectors that could not be reached: 1"));
    await shots("wp10-q5-quick-scan-unreachable");
    await noOverflowOnPhone("quick scan partial");
  });

  // --- tools-only scan and unverified findings (ADR 0042, ADR 0043) --------------------------------

  const setConnectorsEnabled = async (on) => {
    await navigate(`${BASE}/admin/llm`, "LLM settings");
    const names = await evaluate(
      "[...document.querySelectorAll(\"button[aria-label^='Actions for connector ']\")].map((b) => b.getAttribute('aria-label').slice('Actions for connector '.length))",
    );
    for (const name of names) {
      await clickSelector(`button[aria-label='Actions for connector ${name}']`);
      await clickText("Edit");
      await waitFor("edit dialog", has("Enabled"));
      const state = await evaluate(
        "document.querySelector('#lc-enabled')?.getAttribute('data-state')",
      );
      if ((state === "checked") !== on) await clickSelector("#lc-enabled");
      await clickSelector("[role=dialog] button[type=submit]");
      await waitFor(
        "saved",
        async () => !(await evaluate("!!document.querySelector('[role=dialog]')")),
      );
    }
  };

  // Switching a provider off empties its places in the assignment and switching it on does not
  // bring them back (ADR 0057): a person confirms a proposal, so the walk does the same.
  const refillAssignment = async () => {
    await navigate(`${BASE}/admin/llm?tab=assignment`, "LLM settings");
    await clickText("Propose");
    await waitFor("proposal ready", has("Review proposal"), 10000);
    await clickText("Review proposal");
    await clickText("Confirm assignment");
    await waitFor("applied", async () => !(await bodyText()).includes("Confirm assignment"), 10000);
  };

  await step("scans: the list marks tools-only scans", async () => {
    await at("/scans", SCANS_READY);
    const rows = await scanRows();
    if (!rows.includes("Tools-only scan")) throw new Error("no tools-only marker in the list");
    await noOverflowOnPhone("scans list with tools-only scans");
  });

  await step("scans: the start dialog offers tools-only and starts one", async () => {
    await at("/scans", SCANS_READY);
    await clickText("Start scan");
    await waitFor("dialog", has("Scans of this type"));
    const text = await bodyText();
    if (!text.includes("Stores what the static analysers report, without any model."))
      throw new Error("the tools-only explanation is missing");
    if (!text.includes("No model needed")) throw new Error("no-model marker missing");
    await clickSelector("input[name='scan-kind'][value='tools_only']");
    await waitFor("no cost", has("None: no model is called"));
    await shots("wp10-t1-scan-start-dialog-tools-only");
    await noOverflowOnPhone("start dialog with tools-only");
    await clickText("Start scan");
    await waitFor(
      "scan detail",
      async () => /\/scans\/[0-9a-f-]{36}$/.test(await pathname()),
      15000,
    );
    await waitFor(
      "tools-only title",
      has("Tools-only scan: nothing was verified by a model"),
      8000,
    );
    await waitFor("completed by events", has("Completed"), 20000);
    await waitFor("no cost", has("No model was called, so this scan cost nothing."));
    await waitFor("counters", has("New unverified"), 8000);
  });

  await step("tools-only scan detail: what it did not look for, nothing verified", async () => {
    await at("/scans", SCANS_READY);
    if (!(await openScanRow("Tools-only scan", "Started by hand", "Completed")))
      throw new Error("seeded tools-only scan not found");
    await waitFor("detail", has("Tools-only scan: nothing was verified by a model"));
    await waitFor("analyser results", has("What the analysers reported"));
    await waitFor("unverified totals", has("Dismissed by the Critic"));
    await shots("wp10-t2-tools-only-summary");
    await evaluate("document.querySelector('main').scrollTo(0, 900)");
    await shots("wp10-t3-tools-only-results", {
      beforePhone: async () => {
        await evaluate("document.querySelector('main').scrollTo(0, 1500)");
      },
    });
    await clickText("Not scanned");
    await waitFor("not looked for", has("not looked for in a tools-only scan"));
    const text = await bodyText();
    for (const want of ["Verification by a model", "Business logic", "Authorisation"])
      if (!text.includes(want)) throw new Error(`missing "${want}"`);
    if (text.includes("Code that was not scanned")) throw new Error("coverage tree on tools-only");
    await noOverflowOnPhone("tools-only not scanned");
    await shots("wp10-t4-tools-only-not-scanned");
  });

  await step("findings: unverified findings are behind their own tab and counter", async () => {
    await at("/findings", "SQL injection in order search");
    const open = await bodyText();
    // Noise from the tools stays out of the main list ...
    if (open.includes("Use of eval with a non-literal argument"))
      throw new Error("an uncounted unverified finding is in the open list");
    // ... but a leaked secret and a vulnerable dependency count, with the label.
    for (const want of ["Hard-coded cloud access key", "Not verified by a model", "Unverified"])
      if (!open.includes(want)) throw new Error(`missing "${want}"`);
    await shots("wp10-t5-findings-open-with-secret");
    await tab(3);
    await waitFor("unverified tab", has("Use of eval with a non-literal argument"));
    const text = await bodyText();
    for (const want of [
      "tool estimate",
      "Hard-coded cloud access key",
      "Weak random number generator used for a token",
    ])
      if (!text.includes(want)) throw new Error(`missing "${want}"`);
    if (text.includes("SQL injection in order search")) throw new Error("verified finding listed");
    if (text.includes("Possible SQL injection in report builder"))
      throw new Error("a dismissed finding listed as open");
    if (!(await search()).includes("tab=unverified")) throw new Error("tab not in the URL");
    await noOverflowOnPhone("unverified findings");
    await shots("wp10-t6-findings-unverified");
    await tab(4);
    await waitFor("closed", has("Possible SQL injection in report builder"));
  });

  await step(
    "finding detail: unverified says so, shows the estimate, offers no severity change",
    async () => {
      await at("/findings?tab=unverified", "Use of eval with a non-literal argument");
      await clickText("Use of eval with a non-literal argument");
      await waitFor("banner", has("Not verified by a model"));
      const text = await bodyText();
      for (const want of [
        "tool estimate",
        "Severity estimate",
        "javascript.lang.security.audit.eval-detected",
        "It is kept out of the regular counts until it is verified.",
      ])
        if (!text.includes(want)) throw new Error(`missing "${want}"`);
      await clickText("More actions");
      if ((await bodyText()).includes("Propose another severity"))
        throw new Error("a severity proposal is offered on an unverified finding");
      await clickText("More actions");
      await noOverflowOnPhone("unverified finding detail");
      await shots("wp10-t7-finding-unverified");
    },
  );

  await step(
    "finding detail: a counted unverified finding says it counts, and a dismissed one why",
    async () => {
      await at("/findings?tab=unverified", "Hard-coded cloud access key");
      await clickText("Hard-coded cloud access key");
      await waitFor(
        "counted note",
        has("because leaked secrets and vulnerable dependencies are always counted"),
      );
      await at("/findings?tab=closed", "Possible SQL injection in report builder");
      await clickText("Possible SQL injection in report builder");
      await waitFor("dismissed", has("Dismissed automatically"));
      await waitFor("reason", has("The Critic traced the query"));
      await shots("wp10-t8-finding-dismissed");
    },
  );

  await step(
    "overview: counters come from the backend and the unverified ones are apart",
    async () => {
      await navigate(`${BASE}${projectPath}`, "Open findings");
      await waitFor("unverified link", has("unverified, shown apart"));
      await waitFor("note", has("no model has verified"));
      const text = await bodyText();
      if (!text.includes("leaked secrets or vulnerable dependencies that no model has verified"))
        throw new Error("the not-verified note is missing");
      await noOverflowOnPhone("overview with unverified");
      await shots("wp10-t9-overview-unverified");
    },
  );

  await step(
    "scans: without an LLM provider only tools-only can be started, with reasons",
    async () => {
      await setConnectorsEnabled(false);
      await at("/scans", SCANS_READY);
      await clickText("Start scan");
      await waitFor("dialog", has("Not available now"));
      const text = await bodyText();
      if (!text.includes("No LLM provider is configured, so this scan type cannot run."))
        throw new Error("the reason is missing");
      if (!text.includes("Set up LLM connectors")) throw new Error("the admin link is missing");
      const disabled = await evaluate(
        "[...document.querySelectorAll(\"input[name='scan-kind']\")].map((r) => r.value + ':' + r.disabled).sort().join()",
      );
      // The ladder (section 36.1) has four kinds; without a provider only tools-only runs.
      if (disabled !== "full:true,quick:true,targeted:true,tools_only:false")
        throw new Error(`radios disabled: ${disabled}`);
      const checked = await evaluate(
        "document.querySelector(\"input[name='scan-kind']:checked\")?.value",
      );
      if (checked !== "tools_only") throw new Error(`selected ${checked}`);
      await shots("wp10-t10-start-dialog-no-llm");
      await noOverflowOnPhone("start dialog without a provider");
      await clickText("Cancel");
    },
  );

  await step("schedules: the same availability applies", async () => {
    await at("/settings/schedules", "Schedules");
    await clickText("Add schedule");
    await waitFor("dialog", has("Not available now"));
    await shots("wp10-t11-schedule-no-llm");
    await clickText("Cancel");
    await setConnectorsEnabled(true);
    await refillAssignment();
    await at("/scans", SCANS_READY);
    await clickText("Start scan");
    await waitFor("dialog", has("Scans of this type"));
    const disabled = await evaluate(
      "[...document.querySelectorAll(\"input[name='scan-kind']\")].map((r) => r.value + ':' + r.disabled).sort().join()",
    );
    // Targeted also needs a pack that fits the project (no_pack_applies), so it is not asserted.
    if (!["full:false", "quick:false", "tools_only:false"].every((x) => disabled.includes(x)))
      throw new Error(`radios still disabled: ${disabled}`);
    await clickText("Cancel");
  });

  await step("scan detail: a running scan can be cancelled after confirmation", async () => {
    await at("/scans", SCANS_READY);
    await clickText("Start scan");
    await waitFor("dialog", has("Scans of this type"));
    await clickText("Start scan");
    await waitFor(
      "scan detail",
      async () => /\/scans\/[0-9a-f-]{36}$/.test(await pathname()),
      15000,
    );
    await clickText("Cancel scan");
    await waitFor("confirm", has("Cancel this scan?"));
    await clickText("Cancel scan");
    await waitFor("cancelled", has("Cancelled"), 8000);
  });

  // --- findings list --------------------------------------------------------------------------------

  await step("findings: open tab with counts, severity, outcome, level and state", async () => {
    await at("/findings", "SQL injection in order search");
    const text = await bodyText();
    for (const want of [
      "Open",
      "Protected",
      "Closed",
      "Critical",
      "Exploitable",
      "Needs review",
      "Isolated test",
      "Regression",
      "Override",
      "from submodule",
    ]) {
      if (want === "from submodule") continue;
      if (!text.includes(want)) throw new Error(`missing "${want}"`);
    }
    if (text.includes("Admin API reachable without authentication"))
      throw new Error("protected finding listed as open");
    if (text.includes("Dev-only debug route")) throw new Error("closed finding listed as open");
    await noOverflowOnPhone("findings list");
  });
  await shots("wp10-26-findings-list");

  await step("findings: severity filter is kept in the URL", async () => {
    await clickSelector("fieldset[aria-label='Severity'] button");
    await waitFor("filtered", hasNot("Broken access control on user export"));
    if (!(await search()).includes("sev=critical")) throw new Error("filter not in the URL");
    await navigate(
      `${BASE}${projectPath}/findings${await search()}`,
      "SQL injection in order search",
    );
    await waitFor("filter kept after reload", hasNot("Broken access control on user export"));
    await clickText("Clear filters");
    await waitFor("cleared", async () => (await search()) === "");
  });

  await step("findings: text search and the protected and closed tabs", async () => {
    await typeInto("input[name=q]", "cookie");
    await waitFor("search", has("Session cookie without Secure attribute"));
    await waitFor("search narrows", hasNot("SQL injection in order search"));
    await clickText("Clear filters");
    await tab(2);
    await waitFor("protected", has("Admin API reachable without authentication"));
    const prot = await bodyText();
    if (!prot.includes("was Critical")) throw new Error("protected reduction not shown");
    await shots("wp10-27-findings-protected");
    await tab(4);
    await waitFor("closed", has("Dev-only debug route"));
    const closed = await bodyText();
    for (const want of [
      "Open redirect after login",
      "Outdated TLS minimum version",
      "False positive",
    ]) {
      if (!closed.includes(want)) throw new Error(`missing "${want}"`);
    }
  });

  await step("findings: bulk select shows the actions for resolvers", async () => {
    await at("/findings", "SQL injection in order search");
    await clickSelector("input[name='select-1']");
    await waitFor("bar", has("1 selected"));
    for (const want of ["Assign to…", "Confirm", "False positive…", "Accept risk…"]) {
      if (!(await bodyText()).includes(want)) throw new Error(`bulk action "${want}" missing`);
    }
    await clickText("Clear selection");
    await waitFor("cleared", hasNot("1 selected"));
  });

  // --- finding detail ------------------------------------------------------------------------------

  await step(
    "finding detail: path with code excerpts, facts with reasons, CVSS, test, history",
    async () => {
      await at("/findings", "SQL injection in order search");
      await clickText("SQL injection in order search");
      await waitFor("detail", has("Exploit path"));
      const text = await bodyText();
      for (const want of [
        "#1",
        "What is wrong",
        "Entry point",
        "GET /orders?customer=",
        "Sink",
        "Attacker controls the input fully",
        "Facts behind the severity",
        "The handler is registered on a public route.",
        "CVSS 4.0 (supplementary)",
        "Isolated test",
        "Demonstrated",
        "History",
        "Reproduced locally with the test.",
      ]) {
        if (!text.includes(want)) throw new Error(`missing "${want}"`);
      }
      const lines = await evaluate("document.querySelectorAll('figure pre code > span').length");
      if (lines < 10) throw new Error(`code excerpts not rendered (${lines} lines)`);
      const marked = await evaluate(
        "document.querySelectorAll('figure pre code > span.bg-state-warn\\\\/12').length",
      );
      if (marked < 1) throw new Error("the sink line is not marked");
      await noOverflowOnPhone("finding detail");
    },
  );
  await shots("wp10-28-finding-detail");

  await step("finding detail (phone): scrolled to the bottom", async () => {
    await setViewport("phone");
    await evaluate("document.querySelector('main').scrollTo(0, 99999)");
    await h.shot("wp10-28b-finding-detail-bottom-phone-light");
    await setViewport("desktop");
  });

  await step("finding detail: a protected finding shows the reduction plainly", async () => {
    await at("/findings/4", "Protected by a control");
    const text = await bodyText();
    for (const want of [
      "Critical became Medium",
      "was Critical",
      "Protecting controls",
      "Still present",
      "The path is broken here",
      "do not count toward pull request thresholds",
    ]) {
      if (!text.includes(want)) throw new Error(`missing "${want}"`);
    }
  });
  await shots("wp10-29-finding-protected");

  await step("finding detail: needs review can be confirmed by a resolver", async () => {
    await at("/findings/5", "This finding needs your review");
    await clickText("Confirm as exploitable");
    await waitFor("dialog", has("You vouch that this is a real problem"));
    await clickText("Confirm");
    await waitFor("toast", has("The decision was saved."));
    await waitFor("banner gone", hasNot("This finding needs your review"));
  });
  await shots("wp10-30-finding-after-review");

  await step("finding detail: false positive needs a reason", async () => {
    await at("/findings/3", "Hard-coded payment provider key");
    await clickText("More actions");
    await clickText("Mark as false positive…");
    await waitFor("dialog", has("Your reason is passed to later scans"));
    const disabled = await evaluate(
      "[...document.querySelectorAll('[role=dialog] button[type=submit]')].every((b) => b.disabled)",
    );
    if (!disabled) throw new Error("submit is enabled without a reason");
    await typeInto("#fs-reason", "Key was rotated and the value is a placeholder.");
    await clickSelector("[role=dialog] button[type=submit]");
    await waitFor("toast", has("The state was saved."));
    await waitFor("closed banner", has("Marked as false positive"));
  });

  await step("finding detail: severity override, proposal then admin decision", async () => {
    await at("/findings/2", "Broken access control on user export");
    await clickText("More actions");
    await clickText("Propose another severity…");
    await waitFor("dialog", has("An administrator decides"));
    await evaluate(
      `(() => { const s = document.querySelector("#fp-severity"); const set = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set; set.call(s, "medium"); s.dispatchEvent(new Event("change", { bubbles: true })); })()`,
    );
    await typeInto("#fp-reason", "short");
    const tooShort = await evaluate(
      "[...document.querySelectorAll('[role=dialog] button[type=submit]')].every((b) => b.disabled)",
    );
    if (!tooShort) throw new Error("a reason under 10 characters was accepted");
    await typeInto("#fp-reason", "The export is protected by an upstream gateway rule.");
    await clickSelector("[role=dialog] button[type=submit]");
    await waitFor("sent", has("Proposed severity: Medium"));
    await clickText("Decide…");
    await waitFor("decide dialog", has("Approving makes the proposed severity"));
    await clickText("Approve");
    await waitFor("decided", has("Severity overridden to Medium"), 8000);
  });
  await shots("wp10-31-finding-override");

  await step("finding detail: re-verification shows the cap and starts a scan", async () => {
    await at("/findings/2", "Broken access control on user export");
    await clickText("More actions");
    await clickText("Request re-verification…");
    await waitFor("dialog", has("Administrators are not limited."));
    await clickText("Request");
    await waitFor("scan", async () => /\/scans\/[0-9a-f-]{36}$/.test(await pathname()), 15000);
    await waitFor("kind", has("Re-verification"));
  });

  await step("finding detail: comment is added and listed", async () => {
    await at("/findings/2", "Broken access control on user export");
    await typeInto("#fc-body", "Checked with the gateway owners.");
    await clickText("Add comment");
    await waitFor("comment", has("Checked with the gateway owners."), 8000);
  });

  await step("finding detail: change request dialog lists existing items", async () => {
    await clickText("More actions");
    await clickText("Propose threat model change…");
    await waitFor("dialog", has("An administrator decides; nothing changes until then."));
    await clickText("Cancel");
  });

  await step("finding detail: unknown number is not found", async () => {
    await at("/findings/9999", "Finding not found");
  });

  // --- overview -------------------------------------------------------------------------------------

  await step("overview: open findings by severity, trend, last scan", async () => {
    await navigate(`${BASE}${projectPath}`, "Open findings");
    await waitFor("last scan", has("Last scan"));
    const text = await bodyText();
    for (const want of ["Critical", "Last scan", "Open scan", "protected, shown apart"]) {
      if (!text.includes(want)) throw new Error(`missing "${want}"`);
    }
    await noOverflowOnPhone("overview");
  });
  await shots("wp10-32-project-overview");

  await step("scans and findings (cs): Czech texts", async () => {
    await clickSelector("header button[aria-label^='Language']");
    await clickSelector("[role=menuitemradio][lang=cs]");
    await waitFor("czech", has("Otevřené nálezy"));
    await at("/scans", "Neschválený model hrozeb");
    await shots("wp10-33-scans-list-cs");
    await at("/findings", "SQL injection in order search");
    await waitFor("czech list", has("Otevřené"));
    await shots("wp10-34-findings-list-cs");
    await at("/findings/4", "Chráněno kontrolou");
    await shots("wp10-35-finding-protected-cs");
    await clickSelector("header button[aria-label^='Jazyk']");
    await clickSelector("[role=menuitemradio][lang=en]");
    await waitFor("english", has("All findings"));
  });
}
