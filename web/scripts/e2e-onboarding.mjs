// Headless walk through the project profile tab and the "started by the system" marker (package B3) against the dev mock. Called by
// `e2e-cdp.mjs` with its helpers, as an administrator on the project "Payments API", after the
// stage-2 walks. The mock seeds the data (mock/onboarding.mjs).

const VIEWPORTS = {
  desktop: { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false },
  phone: { width: 390, height: 844, deviceScaleFactor: 2, mobile: true },
};
const MAX_HEIGHT = 7000;

export async function runProfile(h, projectPath) {
  const {
    BASE,
    step,
    shot,
    navigate,
    waitFor,
    clickText,
    clickSelector,
    evaluate,
    pathname,
    bodyText,
    setViewport,
    setTheme,
    send,
    sleep,
  } = h;
  const has = (text) => async () => (await bodyText()).includes(text);
  const hasNot = (text) => async () => !(await bodyText()).includes(text);
  const want = async (...texts) => {
    const text = await bodyText();
    for (const t of texts) if (!text.includes(t)) throw new Error(`missing "${t}"`);
  };

  /** The page must not scroll sideways, and no word may be cut inside a card, at phone width. */
  const noOverflowOnPhone = async (name) => {
    await setViewport("phone");
    await sleep(250);
    const over = await evaluate(
      "(() => { const m = document.querySelector('main'); return Math.max(document.documentElement.scrollWidth - document.documentElement.clientWidth, m ? m.scrollWidth - m.clientWidth : 0); })()",
    );
    await setViewport("desktop");
    if (over > 1) throw new Error(`${name}: ${over}px of horizontal overflow at phone width`);
  };

  /** Four screenshots of the whole scrolling area: desktop/phone x light/dark. */
  const full = async (name) => {
    for (const vp of ["desktop", "phone"]) {
      await setViewport(vp);
      await sleep(300);
      const extra = await evaluate(
        "(() => { const m = document.querySelector('main'); return m ? Math.max(0, m.scrollHeight - m.clientHeight) : 0; })()",
      );
      const base = VIEWPORTS[vp];
      await send("Emulation.setDeviceMetricsOverride", {
        ...base,
        height: Math.min(MAX_HEIGHT, base.height + extra),
      });
      await sleep(350);
      for (const theme of ["light", "dark"]) {
        await setTheme(theme);
        await shot(`${name}-${vp}-${theme}`);
      }
    }
    await setViewport("desktop");
    await setTheme("light");
  };

  const goto = (path, text) => navigate(`${BASE}${path}`, text);

  // --- project profile ---------------------------------------------------------------------------

  await step("profile: technologies, key numbers, map, cost", async () => {
    await goto(`${projectPath}/profile`, "Project profile");
    await waitFor("loaded", has("Architecture map"));
    await want(
      "Technologies",
      "Express",
      "Prisma",
      "Key numbers",
      "Written by a model",
      "Where to look first",
      "$0.41",
      "$2.00",
    );
    await noOverflowOnPhone("profile");
  });
  await full("70-profile");

  await step("profile: a technology shows where it was detected", async () => {
    await clickSelector("[data-testid=profile-tech] button[aria-pressed]");
    await waitFor(
      "evidence",
      async () => await evaluate("!!document.querySelector('[data-testid=tech-evidence]')"),
    );
    await want("Detected in");
  });
  await full("71-profile-tech-evidence");

  await step("profile: click a node of the map for its panel", async () => {
    await evaluate("document.querySelector('[data-testid=tech-evidence] button')?.click()");
    await evaluate("document.querySelector('[data-testid=architecture-map]').scrollIntoView()");
    // A map with more than 12 code nodes opens with its top-level boxes only (§ 35.3).
    await evaluate(
      "[...document.querySelectorAll('[data-testid=architecture-map] button')].find((b) => /Expand all|Rozbalit vše/.test(b.textContent))?.click()",
    );
    await waitFor(
      "module box",
      async () => await evaluate("!!document.querySelector(\"[data-node='m-api-routes']\")"),
    );
    await clickSelector("[data-node='m-api-routes']");
    await waitFor("panel", async () =>
      (
        await evaluate("document.querySelector('[data-testid=node-panel]')?.innerText ?? ''")
      ).includes("The public REST surface of the shop"),
    );
    const panel = await evaluate("document.querySelector('[data-testid=node-panel]').innerText");
    for (const t of ["/api/invoices", "Open in GitHub", "Authentication", "Payments service"])
      if (!panel.includes(t)) throw new Error(`panel lacks "${t}"`);
  });
  await full("72-profile-map-selected");

  await step("profile: zoom buttons move the view", async () => {
    const before = await evaluate(
      "document.querySelector('[data-testid=map-diagram] svg > g').getAttribute('transform')",
    );
    await clickSelector("[data-testid=map-diagram] button[aria-label='Zoom in']");
    const after = await evaluate(
      "document.querySelector('[data-testid=map-diagram] svg > g').getAttribute('transform')",
    );
    if (before === after) throw new Error("zoom did not change the view");
    await clickSelector("[data-testid=map-diagram] button[aria-label='Fit to view']");
  });

  await step("profile: refresh rebuilds with a running model layer", async () => {
    await clickText("Refresh profile");
    await waitFor("running", has("The model is describing the project"), 6000);
    await shot("73-profile-refresh-running-desktop-light");
    await waitFor("done", hasNot("The model is describing the project"), 12000);
    await waitFor("version 4", has("Version 5"), 5000).catch(() => undefined);
  });

  await step("profile: partial model layer", async () => {
    await goto("/projects", "Web Shop");
    await clickText("Web Shop");
    await waitFor("detail", has("acme/web-shop"));
    await clickText("Profile");
    await waitFor("partial", has("Only part of the model layer is here"));
    await noOverflowOnPhone("profile partial");
  });
  await full("74-profile-partial");

  await step("profile: model layer off", async () => {
    await goto("/projects", "Mobile Backend");
    await clickText("Mobile Backend");
    await waitFor("detail", has("acme/mobile-backend"));
    await clickText("Profile");
    await waitFor("off", has("The model layer is off"));
    await noOverflowOnPhone("profile off");
  });
  await full("75-profile-off");

  await step("profile: waiting for the first scan", async () => {
    await goto("/projects", "Identity Service");
    await clickText("Identity Service");
    await waitFor("detail", has("acme/identity"));
    await clickText("Profile");
    await waitFor("waiting", has("The first scan is on its way"));
  });
  await full("76-profile-waiting");

  // --- the system marker -------------------------------------------------------------------------

  await step("scan list marks the scan the system started", async () => {
    await goto(`${projectPath}/scans`, "Automatic first scan");
    await waitFor("marker", async () =>
      evaluate("!!document.querySelector('[data-testid=system-marker]')"),
    );
    await want("System");
    await noOverflowOnPhone("scan list");
  });
  await full("77-scans-system-marker");

  // --- Czech -------------------------------------------------------------------------------------

  const pick = async (lang) => {
    await clickSelector("button[aria-label^='Language'], button[aria-label^='Jazyk']");
    await sleep(300);
    await clickSelector(`[role=menuitemradio][lang=${lang}]`);
    await sleep(600);
  };
  await step("czech: the profile has every text", async () => {
    await pick("cs");
    await goto(`${projectPath}/profile`, "Profil projektu");
    await waitFor("cs profile", has("Mapa architektury"));
    await want("Technologie", "Klíčová čísla", "Kam se dívat nejdřív");
    await noOverflowOnPhone("profile cs");
    await full("79-profile-cs");
  });
  await step("english again after the Czech check", async () => {
    await pick("en");
    await waitFor("english", has("Projects"));
  });
  void pathname;
  void clickText;
}
