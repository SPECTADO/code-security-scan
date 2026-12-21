// Headless walk through the provider-refusal screens (docs/design/stage2.md § 33, ADR 0047)
// against the dev mock: the providers the provider refused (credit, key), a model that could not be
// evaluated because of it, and the partial scan that stopped on a refusal (detail, usage failures,
// list). Called by `e2e-cdp.mjs` with its helpers, as an administrator. Screenshots are named `pe-*`.

export async function runProviderErrors(h, projectPath) {
  const {
    BASE,
    step,
    shots,
    navigate,
    waitFor,
    clickText,
    evaluate,
    bodyText,
    setViewport,
    sleep,
  } = h;
  const has = (text) => async () => (await bodyText()).includes(text);
  const want = async (...texts) => {
    const text = await bodyText();
    for (const t of texts) if (!text.includes(t)) throw new Error(`missing "${t}"`);
  };
  const wantNot = async (...texts) => {
    const text = await bodyText();
    for (const t of texts) if (text.includes(t)) throw new Error(`unexpected "${t}"`);
  };
  const noOverflowOnPhone = async (name) => {
    await setViewport("phone");
    await sleep(250);
    const over = await evaluate(
      "(() => { const m = document.querySelector('main'); return Math.max(document.documentElement.scrollWidth - document.documentElement.clientWidth, m ? m.scrollWidth - m.clientWidth : 0); })()",
    );
    await setViewport("desktop");
    if (over > 1) throw new Error(`${name}: ${over}px of horizontal overflow at phone width`);
  };
  // --- providers: the refusal of each, in words ---------------------------------------------------

  await step("provider errors: providers out of rotation say why", async () => {
    await navigate(`${BASE}/admin/llm`, "openrouter-spare");
    await want(
      "refused by the provider (no credit left)",
      "refused by the provider (the API key was rejected)",
      "HTTP 402",
      "HTTP 401",
      "Insufficient credits.",
    );
    const n = await evaluate("document.querySelectorAll('[data-testid^=provider-out-]').length");
    if (n !== 2) throw new Error(`expected 2 providers out of rotation, got ${n}`);
    await noOverflowOnPhone("providers out of rotation");
  });
  await shots("pe-1-providers");

  await step("provider errors: a model not evaluated says the provider refused", async () => {
    await want("Not evaluated", "Refused by the provider: no credit left");
  });

  // --- scans -------------------------------------------------------------------------------------

  await step(
    "provider errors: the scan list says what happened and that it can continue",
    async () => {
      await navigate(`${BASE}${projectPath}/scans`, "release/3.0").catch(async () => {
        await navigate(`${BASE}${projectPath}/scans`, "Scans");
      });
      await waitFor("refused row", async () =>
        evaluate("!!document.querySelector('[data-testid=row-refused]')"),
      );
      await want("The provider refused calls. You can continue this scan once the cause is fixed.");
      await noOverflowOnPhone("scan list refused");
    },
  );
  await shots("pe-5-scan-list");

  await step(
    "provider errors: scan detail names the refusal, usage lists failed calls",
    async () => {
      await evaluate(
        "document.querySelector('[data-testid=row-refused]').previousElementSibling.click()",
      );
      await waitFor("detail", has("This scan is partial"));
      await want(
        "The provider refused the calls: no credit left.",
        "The model anthropic/claude-haiku-4 was refused: the model was not found.",
        "you can continue this scan",
        "Show failed calls",
      );
      await noOverflowOnPhone("scan detail refused");
    },
  );
  await shots("pe-6-scan-detail");

  await step(
    "provider errors: failed calls by reason, with the provider message for admins",
    async () => {
      await clickText("Show failed calls");
      await waitFor("failures", async () =>
        evaluate("!!document.querySelector('[data-testid=failures-card]')"),
      );
      await want(
        "Failed calls by reason",
        "no credit left",
        "HTTP 402",
        "5,214 calls",
        "Reason not recorded",
        "Provider message",
        "purchase more at https://openrouter.ai/settings/credits",
      );
      await noOverflowOnPhone("scan failures");
    },
  );
  await shots("pe-7-scan-failures", {
    beforePhone: async () =>
      evaluate("document.querySelector('[data-testid=failures-card]').scrollIntoView()"),
  });
  void wantNot;
}
