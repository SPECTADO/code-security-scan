import type { scans as en } from "../en/scans";

// Czech texts, namespace `scans` (including the project overview texts, `overview.*`). Typed against the
// English namespace: a missing or extra key is a compile error.
export const scans: Record<keyof typeof en, string> = {
  // list
  "scans.title": "Skeny",
  "scans.hint":
    "Všechny skeny tohoto projektu, od nejnovějšího. Sken, kterému došel rozpočet nebo čas, je částečný: otevřete ho a uvidíte přesně, co se neskenovalo.",
  "scans.start": "Spustit sken",
  "scans.started": "Sken byl zařazen do fronty.",
  "scans.filter_status": "Filtrovat podle stavu",
  "scans.all_statuses": "Všechny stavy",
  "scans.col_status": "Stav",
  "scans.col_started": "Zahájeno",
  "scans.col_commit": "Commit",
  "scans.col_duration": "Délka",
  "scans.col_cost": "Cena proti stropu",
  "scans.col_findings": "Nálezy",
  "scans.cost_of": "{spent} z {ceiling}",
  "scans.empty_title": "Zatím žádné skeny",
  "scans.empty_text":
    "Spusťte první sken a zjistěte, co je v tomto repozitáři zneužitelné. Použije modely, strop ceny a větev nastavené správcem.",
  "scans.no_results_title": "Žádné odpovídající skeny",
  "scans.no_results": "Žádný sken nemá tento stav.",
  "scans.load_error": "Skeny se nepodařilo načíst",
  "scans.load_more": "Zobrazit starší skeny",
  "scans.threat_model_draft": "Neschválený model hrozeb",
  "scans.kind.full": "Plný sken",
  "scans.kind.reverify": "Opětovné ověření",
  "scans.kind.quick": "Rychlý sken",
  "scans.kind.tools_only": "Sken jen nástroji",
  "scans.kind.legend": "Typ skenu",
  "scans.kind.full_text":
    "Prohledá celý projekt všemi agenty. Je pomalejší a dražší; najde i chyby logiky a řízení přístupu.",
  "scans.kind.quick_text":
    "Ověří jen to, co nahlásí statické analyzátory. Je rychlý a levný, ale nehledá chyby logiky ani řízení přístupu.",
  "scans.quick_title": "Rychlý sken",
  "scans.err.no_models_quick":
    "Pro rychlý sken není nastaven žádný použitelný model (potřebuje skupiny critic a reporter). Správce musí nejdřív nastavit modely.",
  "scans.err.kind": "Tento typ skenu nelze zde použít.",
  "scans.partial.llm_unreachable_detail":
    "Nedostupné konektory modelů: {n}. Už se nevolaly a úlohy, které je potřebovaly, se neopakovaly; dotčení kandidáti vyžadují kontrolu.",
  "scans.quick.title": "Rychlý sken: nehledalo se vše",
  "scans.quick.text":
    "Ověřilo se jen to, co nahlásily statické analyzátory. Tento sken nehledal chyby logiky ani řízení přístupu, takže absence takových nálezů nic nedokazuje. Pro ně spusťte plný sken.",
  "scans.quick.over_cap":
    "{n} nálezů analyzátorů zůstalo neověřeno, protože byl dosažen limit kandidátů.",
  "scans.quick.result_title": "Nálezy analyzátorů",
  "scans.quick.result_text": "Jak se nálezy klasických analyzátorů staly kandidáty k ověření.",
  "scans.quick.hits": "Nálezy",
  "scans.quick.candidates": "Kandidáti",
  "scans.quick.merged": "Sloučené duplicity",
  "scans.quick.no_class": "Bez třídy",
  "scans.quick.tools": "Běhy analyzátorů",
  "scans.quick.ns_intro":
    "Rychlý sken neplánuje soubory ani jednotky, proto není strom pokrytí. Toto je to, co nehledal.",
  "scans.quick.ns_title": "Nehledalo se",
  "scans.quick.ns_text": "Mezery rychlého skenu s důvodem každé z nich.",
  "scans.quick.class_not_looked": "rychlý sken tuto třídu nehledá",
  "scans.quick.tool_missing": "nedoběhl ({status})",
  "scans.run_status.running": "Běží",
  "scans.run_status.done": "Hotovo",
  "scans.run_status.failed": "Selhal",
  "scans.run_status.timeout": "Vypršel čas",
  "scans.run_status.skipped": "Přeskočen",
  "scans.run_status.unknown": "Neznámý",
  "scans.trigger.manual": "Spuštěno ručně",
  "scans.trigger.schedule": "Plán",
  "scans.trigger.bench": "Benchmark",
  "scans.trigger.reverify": "Opětovné ověření",
  "scans.trigger.auto": "Automatický první sken",
  "scans.status.queued": "Ve frontě",
  "scans.status.running": "Běží",
  "scans.status.completed": "Dokončeno",
  "scans.status.partial": "Částečný",
  "scans.status.failed": "Selhalo",
  "scans.status.cancelled": "Zrušeno",

  // start dialog
  "scans.start_title": "Spustit sken",
  "scans.start_text":
    "Sken přečte výchozí větev v jejím aktuálním commitu. Repozitář nikdy nemění.",
  "scans.start_branch": "Větev",
  "scans.start_ceiling": "Strop ceny",
  "scans.start_estimate": "Cena předchozího skenu",
  "scans.start_no_estimate": "Zatím bez odhadu",
  "scans.start_cap": "Skeny tohoto typu",
  "scans.start_cap_admin": "Správci nejsou omezeni",
  "scans.start_cap_used": "{used} z {cap} dnes",
  "scans.start_config_note":
    "Větev, modely a stropy nastavuje správce. Po dosažení stropu se sken zastaví a zobrazí se jako částečný se seznamem toho, co se neskenovalo.",
  "scans.err.conflict": "Sken tohoto projektu už čeká ve frontě nebo běží.",
  "scans.err.conflict_reverify": "Opětovné ověření tohoto nálezu už čeká ve frontě nebo běží.",
  "scans.err.cap":
    "Denní limit ručních skenů tohoto projektu je vyčerpán. Zkuste to později nebo požádejte správce.",
  "scans.err.cap_reverify":
    "Denní limit opětovných ověření tohoto projektu je vyčerpán. Zkuste to později nebo požádejte správce.",
  "scans.err.repository_not_accessible":
    "Token projektu ke GitHubu repozitář nepřečte, proto se sken nespustil. Zkontrolujte přístup k repozitáři, nebo požádejte správce.",
  "scans.err.no_access":
    "Repozitář není ověřen jako veřejný a projekt nemá přiřazený přístup ke GitHubu. Správce musí nejdřív přiřadit přístup.",
  "scans.err.no_models":
    "Pro sken není nastaven žádný použitelný model. Správce musí nejdřív nastavit modely.",

  // detail
  "scans.detail_title": "Sken",
  "scans.reverify_title": "Opětovné ověření",
  "scans.back": "Všechny skeny",
  "scans.not_found_title": "Sken nenalezen",
  "scans.not_found_text": "Tento sken neexistuje, nebo k němu nemáte přístup.",
  "scans.cancel": "Zrušit sken",
  "scans.cancel_title": "Zrušit tento sken?",
  "scans.cancel_text":
    "Sken se zastaví po kroku, na kterém pracuje. Co dosud našel, zůstane; zbytek se vypíše jako neskenovaný.",
  "scans.cancel_requested": "Zrušení bylo vyžádáno.",
  "scans.cancel_pending": "Zrušení bylo vyžádáno. Sken se zastaví po aktuálním kroku.",
  "scans.progress_title": "Průběh",
  "scans.stepper": "Fáze skenu",
  "scans.stepper_skipped": "V tomto skenu se nespouští: {phases}",
  "scans.progress": "{done} z {total}",
  "scans.phase.queued": "Ve frontě",
  "scans.phase.source": "Stažení zdrojů",
  "scans.phase.sandbox": "Příprava sandboxu",
  "scans.phase.prepare": "Instalace a sestavení",
  "scans.phase.index": "Indexace kódu",
  "scans.phase.analysers": "Klasické analyzátory",
  "scans.phase.mapping": "Model hrozeb",
  "scans.phase.plan": "Plán",
  "scans.phase.hunt": "Hledání a ověření",
  "scans.phase.isotest": "Izolované testy",
  "scans.phase.report": "Zpráva",
  "scans.phase.finalise": "Dokončení",
  "scans.phase.cleanup": "Úklid",
  "scans.phase.done": "Hotovo",
  "scans.phase_status.pending": "Čeká",
  "scans.phase_status.running": "Běží",
  "scans.phase_status.done": "Hotovo",
  "scans.phase_status.failed": "Selhalo",
  "scans.phase_status.skipped": "Přeskočeno",
  "scans.failed.title": "Sken selhal",
  "scans.failed.unknown": "Sken skončil chybou.",
  "scans.error_code.repository_not_public":
    "Repozitář není veřejný a projekt nemá přiřazený přístup ke GitHubu.",
  "scans.error_code.repository_visibility_unknown":
    "Viditelnost repozitáře se nepodařilo ověřit. Zkuste to později.",
  "scans.error_code.repository_not_accessible":
    "K repozitáři se nepodařilo přistoupit s přiřazeným přístupem.",
  "scans.error_code.repository_too_large": "Repozitář je větší než povolená velikost.",
  "scans.error_code.clone_failed": "Repozitář se nepodařilo naklonovat.",
  "scans.error_code.index_failed": "Kód se nepodařilo zaindexovat.",
  "scans.error_code.no_usable_models": "Pro sken nebyl k dispozici žádný použitelný model.",
  "scans.error_code.internal": "Sken zastavila vnitřní chyba.",
  "scans.error_code.commit_unavailable":
    "Commit navazovaného skenu už v repozitáři není (například po force-push). Spusťte místo toho nový sken.",
  "scans.partial.title": "Tento sken je částečný",
  "scans.partial.text":
    "Část plánované práce se neudělala. Nálezy níže jsou skutečné, ale to, že v neskenovaných částech nic nenašel, nic neznamená.",
  "scans.partial.show": "Zobrazit, co se neskenovalo",
  "scans.partial.budget_exhausted": "Byl dosažen strop ceny.",
  "scans.partial.token_limit": "Byl dosažen limit tokenů.",
  "scans.partial.time_limit": "Byl dosažen časový limit.",
  "scans.partial.tasks_failed": "Některé úlohy selhaly i po opakování.",
  "scans.partial.llm_unreachable": "Konektor jazykového modelu nebyl dostupný.",
  "scans.partial.llm_refused": "Poskytovatel modelu odmítal volání.",
  "scans.partial.llm_refused_item": "Poskytovatel volání odmítl: {reason}.",
  "scans.partial.llm_refused_model": "Model {model} byl odmítnut: {reason}.",
  "scans.partial.llm_refused_detail":
    "Sken přestal volat to, co bylo odmítnuto, takže úlohy Hunterů, které to potřebovaly, neproběhly; kandidáti, kteří čekali na ověření, zůstávají jako nálezy k posouzení.",
  "scans.partial.llm_refused_continue":
    "Až příčinu odstraníte, můžete sken dokončit: už hotová práce se zachová.",
  "scans.partial.show_failures": "Zobrazit selhaná volání",
  "scans.list.refused": "Poskytovatel volání odmítl. Až příčinu odstraníte, můžete sken dokončit.",
  "scans.failures.title": "Selhaná volání podle důvodu",
  "scans.failures.text":
    "Volání, která skončila chybou, seskupená podle úlohy, modelu a důvodu, který uvedl poskytovatel. Opakování se počítají jako volání.",
  "scans.failures.unclassified": "Důvod nebyl zaznamenán",
  "scans.failures.calls": "volání: {n}",
  "scans.failures.last": "naposledy {when}",
  "scans.failures.message": "Zpráva poskytovatele",
  "scans.tab.summary": "Souhrn",
  "scans.tab.not_scanned": "Neskenováno",
  "scans.tab.candidates": "Zamítnutí kandidáti",
  "scans.tab.analysers": "Analyzátory",
  "scans.tab.usage": "Spotřeba",
  "scans.tab.config": "Konfigurace",

  // budget
  "scans.budget.title": "Rozpočet",
  "scans.budget.aria": "Utraceno {spent}, rezervováno {reserved} ze stropu {ceiling}",
  "scans.budget.spent": "Utraceno",
  "scans.budget.reserved": "Rezervováno",
  "scans.budget.ceiling": "Strop",
  "scans.budget.tokens": "{input} tokenů na vstupu, {output} na výstupu",
  "scans.budget.token_ceiling": "limit tokenů {n}",
  "scans.budget.incomplete": "Některá volání nešlo ocenit, takže zobrazená cena je dolní odhad.",

  // delta
  "scans.delta.new": "nových nálezů",
  "scans.delta.fixed": "opravených nálezů",
  "scans.delta.regressions": "regresí",

  // summary tab
  "scans.summary.title": "Co tento sken našel",
  "scans.summary.new": "Nové",
  "scans.summary.fixed": "Opravené",
  "scans.summary.regressions": "Regrese",
  "scans.summary.protected": "Chráněné",
  "scans.summary.needs_review": "K posouzení",
  "scans.summary.pending": "Souhrn se zobrazí po dokončení skenu.",
  "scans.summary.none": "Tento sken nezaznamenal souhrn.",
  "scans.summary.severity_title": "Otevřené nálezy podle závažnosti",
  "scans.summary.severity_text": "Efektivní závažnost po tomto skenu.",
  "scans.summary.draft_note":
    "Tento sken použil model hrozeb, který ještě nebyl schválen. Jeho nálezy se mohou změnit, až správce model schválí nebo upraví.",
  "scans.summary.draft_link": "Otevřít model hrozeb",
  "scans.estimate.title": "Odhad",
  "scans.estimate.text":
    "Plánovaná práce a očekávaná cena z plánovacího kroku, podle dřívějších skenů projektu.",
  "scans.estimate.cost": "Očekávaná cena",
  "scans.estimate.units": "Jednotky kódu",
  "scans.estimate.tasks": "Úlohy",
  "scans.estimate.fit": "Úrovně, které se pravděpodobně vejdou",

  // not scanned
  "scans.ns.intro":
    "Nic z plánu se nevynechalo kvůli limitům. Vendorovaný, generovaný a testovací kód je řazen na konec, ale stále je v plánu.",
  "scans.ns.partial_note":
    "Tyto části repozitáře byly naplánované, ale neskenovaly se, u každé je uveden důvod. Další sken jim zvýší prioritu.",
  "scans.ns.library_mode":
    "Režim knihovny: nebyl nalezen žádný vstupní bod aplikace, proto se každá exportovaná funkce považovala za dosažitelnou volajícím.",
  "scans.ns.coverage_title": "Kód, který se neskenoval",
  "scans.ns.coverage_text":
    "Adresáře a soubory s plánovanou prací, která se neudělala. Otevřete je a sestoupíte až k jednotkám.",
  "scans.ns.breadcrumb": "Umístění",
  "scans.ns.root": "Repozitář",
  "scans.ns.col_path": "Cesta",
  "scans.ns.col_reason": "Důvod",
  "scans.ns.col_done": "Hotové jednotky",
  "scans.ns.col_gaps": "Mezery",
  "scans.ns.no_gaps_title": "Tady nejsou žádné mezery",
  "scans.ns.no_gaps_text": "Vše plánované pod tímto umístěním bylo naskenováno.",
  "scans.coverage_units": "{done} z {total} jednotek",
  "scans.coverage_tier": "úroveň {tier}",
  "scans.coverage_gaps": "{n}",
  "scans.gap.budget": "Dosažen strop ceny",
  "scans.gap.time_limit": "Dosažen časový limit",
  "scans.gap.task_failed": "Úloha selhala",
  "scans.gap.cancelled": "Sken zrušen",
  "scans.gap.too_large": "Příliš velké pro model",
  "scans.ns.unverified_title": "Neověření kandidáti",
  "scans.ns.unverified_text":
    "Podezření, která sken našel, ale nestihl ověřit. Nejsou to nálezy; další sken se na ně podívá jako na první.",
  "scans.candidate.unverified_budget": "Došel rozpočet",
  "scans.candidate.unverified_time": "Došel čas",
  "scans.candidate.pending": "Čeká",
  "scans.candidate.merged": "Sloučeno",
  "scans.candidate.verified": "Ověřeno",
  "scans.candidate.rejected": "Zamítnuto",
  "scans.ns.hits_title": "Nálezy analyzátorů, které nikdo neposoudil",
  "scans.ns.hits_text":
    "Výsledky klasických analyzátorů, na které se žádný agent nepodíval, protože skenu došly limity.",
  "scans.ns.submodules_title": "Neskenované submoduly",
  "scans.ns.submodules_text":
    "Git submoduly, jejichž kód se nestáhl. Jejich obsah není součástí tohoto skenu.",
  "scans.submodule.fetched": "Staženo",
  "scans.submodule.not_fetched": "Nestaženo (nastavení)",
  "scans.submodule.other_host": "Mimo GitHub",
  "scans.submodule.not_accessible": "Nedostupné",
  "scans.submodule.fetch_failed": "Stažení selhalo",
  "scans.submodule.nested": "Vnořený submodul",
  "scans.submodule.too_large": "Příliš velký",
  "scans.ns.parse_title": "Soubory, které nešlo zpracovat",
  "scans.ns.parse_text": "Indexer tyto soubory nepřečetl, proto se prohledaly jen jako text.",

  // candidates, analysers
  "scans.candidates.title": "Zamítnutí kandidáti",
  "scans.candidates.text":
    "Podezření, která Kritik prověřil a zamítl. Uchovávají se pro audit a měření skeneru; nejsou to nálezy.",
  "scans.candidates.empty": "V tomto skenu nebyl zamítnut žádný kandidát.",
  "scans.analysers.title": "Klasické analyzátory",
  "scans.analysers.text":
    "Výsledky nástrojů Semgrep, Gitleaks a Trivy a co se s nimi stalo. Tajemství jsou zakrytá.",
  "scans.analysers.filter_tool": "Filtrovat podle nástroje",
  "scans.analysers.all_tools": "Všechny nástroje",
  "scans.analysers.filter_disposition": "Filtrovat podle naložení",
  "scans.analysers.all_dispositions": "Všechna naložení",
  "scans.analysers.count": "{n} výsledků",
  "scans.analysers.empty": "Žádný výsledek analyzátorů neodpovídá.",
  "scans.tool.semgrep": "Semgrep",
  "scans.tool.gitleaks": "Gitleaks",
  "scans.tool.trivy": "Trivy",
  "scans.tool.gosec": "gosec",
  "scans.tool.osv_scanner": "OSV-Scanner",
  "scans.disposition.pending": "Čeká",
  "scans.disposition.used_in_candidate": "Použito v kandidátovi",
  "scans.disposition.dismissed_by_hunter": "Odmítnuto lovcem",
  "scans.disposition.not_reviewed": "Neposouzeno",

  // usage
  "scans.usage.title": "Spotřeba",
  "scans.usage.text": "Volání, tokeny a cena podle skupiny agentů a modelu.",
  "scans.usage.empty": "Zatím nebylo uskutečněno žádné volání modelu.",
  "scans.usage.col_group": "Skupina agentů",
  "scans.usage.col_model": "Model",
  "scans.usage.col_calls": "Volání",
  "scans.usage.col_in": "Tokeny na vstupu",
  "scans.usage.col_out": "Tokeny na výstupu",
  "scans.usage.col_cost": "Cena",
  "scans.usage.failed": "{n} selhalo",
  "scans.usage.calls_title": "Volání modelů",
  "scans.usage.calls_text":
    "Metadata posledních volání, pro správce. Texty promptů a odpovědí se tu nezobrazují.",
  "scans.usage.calls_empty": "Není zaznamenáno žádné volání.",
  "scans.group.mapping": "Mapování",
  "scans.group.planner": "Plánovač",
  "scans.group.first_pass": "První průchod",
  "scans.group.hunters": "Lovci",
  "scans.group.critic": "Kritik",
  "scans.group.reporter": "Reportér",
  "scans.group.test_writer": "Autor testů",
  "scans.group.decision": "Rozhodovací vrstva",
  "scans.call.ok": "OK",
  "scans.call.retryable_error": "Opakováno",
  "scans.call.error": "Chyba",
  "scans.call.schema_invalid": "Neplatný výstup",
  "scans.call.refused": "Odmítnuto",
  "scans.call.context_overflow": "Příliš dlouhé",
  "scans.call.budget_denied": "Nad rozpočet",
  "scans.call.cancelled": "Zrušeno",

  // configuration
  "scans.config.run_title": "Běh",
  "scans.config.kind": "Druh",
  "scans.config.trigger": "Spustil",
  "scans.config.branch": "Větev",
  "scans.config.commit": "Commit",
  "scans.config.threat_model": "Verze modelu hrozeb",
  "scans.config.created": "Vytvořeno",
  "scans.config.duration": "Délka",
  "scans.config.snapshot_title": "Použitá konfigurace",
  "scans.config.snapshot_text":
    "Modely, verze promptů, nastavení a otisky obrazů zaznamenané při startu skenu.",
  "scans.config.snapshot_empty": "Nebyla zaznamenána žádná konfigurace.",

  // project overview (OverviewTab)
  "overview.open_title": "Otevřené nálezy",
  "overview.open_text":
    "Otevřené nálezy, které se počítají: ověřené, a navíc uniklá tajemství a zranitelné závislosti, podle závažnosti.",
  "overview.empty_title": "Žádné otevřené nálezy",
  "overview.empty_text":
    "V tomto projektu není otevřené nic zneužitelného. Spusťte sken a zkontrolujte aktuální kód.",
  "overview.never_scanned_text":
    "Tento projekt se ještě neskenoval. Spusťte první sken a nálezy se zobrazí tady.",
  "overview.view_findings": "Zobrazit nálezy",
  "overview.protected_count": "{n} chráněných, zobrazeno zvlášť",
  "overview.trend": "Otevřené nálezy po každém z posledních skenů",
  "overview.trend_title": "Vývoj",
  "overview.last_scan_title": "Poslední sken",
  "overview.last_scan_none": "Zatím žádný sken.",
  "overview.last_scan_open": "Otevřít sken",
  "overview.last_scan_start": "Spustit sken",
  "overview.approvals_title": "Čeká na schválení",
  "overview.approvals_threat_model": "Navržený model hrozeb čeká na schválení.",
  "overview.approvals_open": "Posoudit",
  "overview.approvals_none": "Nic nečeká na schválení.",

  // sken jen nástroji, dostupnost (ADR 0042, ADR 0043)
  "scans.kind.tools_only_text":
    "Uloží, co nahlásí statické analyzátory, bez jakéhokoli modelu. Je zdarma a rychlý, ale nic neověřuje: počítejte se šumem a nehledá chyby logiky ani řízení přístupu.",
  "scans.kind.unavailable": "Teď není k dispozici",
  "scans.kind.needs_model": "Potřebuje jazykový model",
  "scans.kind.no_model_needed": "Model není potřeba",
  "scans.kind.checking": "Zjišťuje se, co lze spustit…",
  "scans.kind.check_failed":
    "Nepodařilo se zjistit, které typy skenu lze spustit. Server při spuštění stejně vše zkontroluje.",
  "scans.unavail.not_allowed": "Skeny tohoto projektu mohou spouštět jen řešitelé a správci.",
  "scans.unavail.repository_not_accessible_short": "Token projektu ke GitHubu repozitář nepřečte.",
  "scans.unavail.repository_not_accessible":
    "GitHub token projektu nemá přístup k repozitáři. Možná ještě čeká na schválení.",
  "scans.unavail.project_not_ready":
    "Repozitář není ověřen jako veřejný a projekt nemá přihlašovací údaje GitHub.",
  "scans.unavail.cap_reached":
    "Denní limit tohoto typu skenu je vyčerpán ({used} z {cap} dnes). Obnoví se za {time}.",
  "scans.unavail.cap_reached_unknown": "Denní limit tohoto typu skenu je vyčerpán ({used} dnes).",
  "scans.unavail.no_connector":
    "Není nastaven žádný poskytovatel LLM, proto tento typ skenu nelze spustit.",
  "scans.unavail.no_connector_member":
    "Není nastaven žádný poskytovatel LLM, proto tento typ skenu nelze spustit. Požádejte správce, aby ho nastavil.",
  "scans.unavail.no_usable_models":
    "Pro skupinu agentů {group} není nastaven žádný použitelný model, proto tento typ skenu nelze spustit.",
  "scans.unavail.no_usable_models_member":
    "Pro skupinu agentů {group} není nastaven žádný použitelný model, proto tento typ skenu nelze spustit. Požádejte správce, aby modely nastavil.",
  "scans.unavail.models_out_of_rotation":
    "Všechny modely skupiny agentů {group} jsou po chybách poskytovatele vyřazené z rotace, proto tento typ skenu teď nelze spustit.",
  "scans.unavail.models_out_of_rotation_member":
    "Všechny modely skupiny agentů {group} jsou dočasně nedostupné, proto tento typ skenu teď nelze spustit. Zkuste to později nebo se obraťte na správce.",
  "scans.unavail.scan_active": "Sken tohoto projektu už je ve frontě nebo běží.",
  "scans.unavail.fix_connectors": "Nastavit konektory LLM",
  "scans.unavail.fix_groups": "Nastavit skupiny agentů",
  "scans.unavail.fix_rotation": "Otevřít nastavení LLM a vrátit model do provozu",
  "scans.unavail.fix_project": "Otevřít nastavení projektu",
  "scans.tools_only_title": "Sken jen nástroji",
  "scans.err.no_connector":
    "Není nastaven žádný poskytovatel LLM. Správce musí nejdřív přidat konektor.",
  "scans.start_cap_today": "{used} z {cap} dnes",
  "scans.start_cost": "Cena",
  "scans.start_cost_none": "Žádná: nevolá se žádný model",
  "scans.tools_only.title": "Sken jen nástroji: nic neověřil model",
  "scans.tools_only.text":
    "Nálezy tohoto skenu jsou to, co nahlásily statické analyzátory, uložené jako neověřené s vlastním odhadem závažnosti nástroje. Jsou zašuměné a nezapočítávají se do hlavních počtů, kromě uniklých tajemství a zranitelných závislostí. Tento sken nehledal chyby logiky ani řízení přístupu. K jejich ověření spusťte rychlý nebo plný sken.",
  "scans.tools_only.show": "Zobrazit neověřené nálezy",
  "scans.tools_only.no_cost": "Nevolal se žádný model, takže sken nic nestál.",
  "scans.tools_only.result_title": "Co nahlásily analyzátory",
  "scans.tools_only.result_text": "Jak se nálezy klasických analyzátorů staly neověřenými nálezy.",
  "scans.tools_only.hits": "Nálezy nástrojů",
  "scans.tools_only.created": "Nové neověřené",
  "scans.tools_only.counted": "Nové, počítané i tak",
  "scans.tools_only.seen": "Existující, znovu nalezené",
  "scans.tools_only.fixed_kept": "Opravené, ponechány uzavřené",
  "scans.tools_only.reused": "Znovu použité verdikty",
  "scans.tools_only.rejected": "Známé jako zamítnuté",
  "scans.tools_only.no_class": "Bez třídy",
  "scans.tools_only.ns_intro":
    "Sken jen nástroji neplánuje soubory ani jednotky, proto není strom pokrytí. Toto je to, co nehledal.",
  "scans.tools_only.ns_title": "Nehledalo se, neověřeno",
  "scans.tools_only.ns_text": "Mezery skenu jen nástroji s důvodem každé z nich.",
  "scans.tools_only.class_not_looked": "sken jen nástroji tuto třídu nehledá",
  "scans.tools_only.no_verification": "Ověření modelem",
  "scans.tools_only.no_verification_text": "žádné: každý vytvořený nález zůstává neověřený",
  "scans.summary.unverified_title": "Neověřeno modelem",
  "scans.summary.unverified_new": "Nové neověřené",
  "scans.summary.unverified_open": "Neověřené, otevřené",
  "scans.summary.unverified_dismissed": "Zamítnuté Kritikem",
  "scans.summary.unverified_text":
    "Nálezy nahlášené analyzátory, které žádný model nepotvrdil. Ověří je rychlý nebo plný sken.",
  "overview.unverified_title": "Neověřeno",
  "overview.unverified_count": "{n} neověřených, zobrazeno zvlášť",
  "overview.unverified_text": "{n} nahlášeno jen nástroji, bez ověření modelem",
  "overview.not_model_verified":
    "{n} z výše uvedených otevřených nálezů jsou uniklá tajemství nebo zranitelné závislosti, které žádný model neověřil.",
  // Pokračování nedokončeného skenu (§ 32, ADR 0046)
  "scans.continue.action": "Pokračovat ve skenu",
  "scans.continue.title": "Pokračovat v tomto skenu?",
  "scans.continue.text":
    "Nový sken naváže tam, kde tento skončil. Zpracuje jen chybějící část, na stejném commitu.",
  "scans.continue.started": "Pokračování je zařazeno do fronty.",
  "scans.continue.what_full":
    "Poběží na stejném commitu {sha}. Hotová práce se převezme (hotové jednotky: {done} z {total}; kandidáti čekající na Kritika: {waiting}).",
  "scans.continue.what_full_plain":
    "Poběží na stejném commitu {sha}. Hotová práce se převezme; zpracují se jen zbývající jednotky a kandidáti čekající na Kritika.",
  "scans.continue.what_quick":
    "Poběží na stejném commitu {sha}. Analyzátory proběhnou znovu; místa, která už byla posouzena, se znovu neplatí.",
  "scans.continue.cap":
    "Započítá se jako 1 z {cap} dnes povolených skenů tohoto typu (využito {used}).",
  "scans.continue.cap_admin": "Započítá se jako jeden dnešní sken; administrátoři nejsou omezeni.",
  "scans.continue.ceiling": "Dostane vlastní, nový strop nákladů {ceiling}.",
  "scans.continue.caveat":
    "Pokud se schválený model hrozeb změnil, dřívější verdikty se posoudí znovu.",
  "scans.continue.until": "V tomto skenu lze pokračovat do {date}.",
  "scans.continue.start_hint":
    "Váš poslední sken skončil nedokončený. Můžete v něm pokračovat místo nového spuštění.",
  "scans.continue.start_hint_link": "Otevřít tento sken",
  "scans.continue.marker_continues": "Pokračování",
  "scans.continue.marker_continued": "Má pokračování",
  "scans.continue.reason.kind_not_continuable":
    "Pokračovat lze jen v plném a rychlém skenu. Sken jen s nástroji spusťte znovu.",
  "scans.continue.reason.not_unfinished": "Pokračovat lze jen v částečném nebo selhaném skenu.",
  "scans.continue.reason.no_usable_work":
    "Tento sken selhal dřív, než vytvořil plán; není v čem pokračovat.",
  "scans.continue.reason.already_continued": "V tomto skenu se už pokračovalo.",
  "scans.continue.reason.superseded":
    "Mezitím skončil novější sken; pokračování na tomto starším commitu by mohlo zrušit jeho výsledky.",
  "scans.continue.reason.too_old": "Ve skenu lze pokračovat 14 dní po jeho skončení.",
  "scans.continue.reason.data_pruned": "Uloženou práci tohoto skenu odstranila retence dat.",
  "scans.continue.reason.unknown": "V tomto skenu teď nelze pokračovat.",
  "scans.chain.title": "Řetěz pokračování",
  "scans.chain.continues": "Pokračuje ve skenu z {date}",
  "scans.chain.continues_plain": "Pokračuje v dřívějším skenu",
  "scans.chain.continued_by": "Navázal na něj sken z {date}",
  "scans.chain.continued_by_plain": "Navázal na něj pozdější sken",
  "scans.chain.links": "Skeny řetězu",
  "scans.chain.this": "Tento sken",
  "scans.chain.cost": "Náklady",
  "scans.chain.incomplete": "(neúplné)",
  "scans.chain.tokens": "Tokeny vstup / výstup",
  "scans.chain.tokens_value": "{in} / {out}",
  "scans.chain.calls": "Volání modelu",
  "scans.chain.duration": "Čas",
  "scans.chain.findings": "Nové nálezy",
  "scans.chain.totals_note": "Součty za všechny skeny řetězu; každý nález se počítá jednou.",
  "scans.ns.continued_title": "Na tento sken navázal pozdější sken",
  "scans.ns.continued_text":
    "Navázal na něj sken z {date}: co se tady nestihlo, převzal on. Co zbývá, uvidíte v něm.",
  "scans.ns.continued_text_plain":
    "Co se tady nestihlo, převzalo pokračování. Co zbývá, uvidíte v něm.",
  "scans.ns.continued_open": "Otevřít pokračování",
  "scans.ns.continues_text":
    "Tento sken pokračuje ve skenu z {date}. Seznam ukazuje, co celému řetězu ještě chybí.",
  "scans.ns.continues_text_plain":
    "Tento sken pokračuje v dřívějším. Seznam ukazuje, co celému řetězu ještě chybí.",
};
