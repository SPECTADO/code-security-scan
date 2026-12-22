import type { scanSettings as en } from "../en/scanSettings";

// Czech texts, namespace `scanSettings`. Typed against the English namespace: a missing or extra
// key is a compile error.
export const scanSettings: Record<keyof typeof en, string> = {
  // Global scan settings
  "scan_settings.title": "Nastavení skenů",
  "scan_settings.subtitle":
    "Výchozí hodnoty pro všechny projekty: kolik smí sken utratit, jak dlouho smí běžet a kam smí dosáhnout. Většinu z nich může projekt přepsat.",
  "scan_settings.load_error": "Nastavení se nepodařilo načíst.",
  "scan_settings.saved": "Nastavení je uloženo.",
  "scan_settings.updated_by": "Naposledy změnil(a) {name}, {when}.",
  "scan_settings.sec_budget": "Rozpočet",
  "scan_settings.sec_budget_hint": "Kolik smí jeden sken utratit a jak dlouho smí trvat.",
  "scan_settings.cost_ceiling": "Strop nákladů na sken (USD)",
  "scan_settings.cost_ceiling_help": "Po dosažení se sken zastaví a ponechá si částečný výsledek.",
  "scan_settings.targeted_cost_ceiling": "Strop nákladů cíleného skenu (USD)",
  "scan_settings.targeted_cost_ceiling_help":
    "Prázdné pole znamená polovinu stropu výše. Po dosažení se cílený sken zastaví a ponechá si částečný výsledek.",
  "scan_settings.targeted_cost_ceiling_project_help":
    "Prázdné pole použije hodnotu z globálního nastavení skenů. Po dosažení se cílený sken zastaví a ponechá si částečný výsledek. Změnit ji může jen administrátor.",
  "scan_settings.token_ceiling": "Strop tokenů na sken",
  "scan_settings.token_ceiling_help": "Volitelné. Vstupní a výstupní tokeny dohromady.",
  "scan_settings.wall_clock": "Časový limit (minuty)",
  "scan_settings.wall_clock_help": "Skutečný čas jednoho skenu.",
  "scan_settings.critic_reserve": "Rezerva pro Critica (%)",
  "scan_settings.critic_reserve_help": "Podíl rozpočtu vyhrazený pro ověřování kandidátů.",
  "scan_settings.reverify_ceiling": "Strop opětovného ověření (USD)",
  "scan_settings.reverify_ceiling_help": "Strop skenu, který znovu zkoumá jeden nález.",
  "scan_settings.carry_over": "Začít tím, co minulý sken přeskočil",
  "scan_settings.carry_over_help":
    "Částečný sken nechá práci nedokončenou; další sken ji udělá první, takže pokrytí roste.",
  "scan_settings.sec_daily": "Denní limity",
  "scan_settings.sec_daily_hint":
    "Chrání před nekontrolovanými náklady. Administrátoři omezeni nejsou.",
  "scan_settings.manual_per_day": "Ruční skeny na projekt a den",
  "scan_settings.manual_per_day_help":
    "0 vypne ruční skeny pro uživatele, kteří nejsou administrátoři.",
  "scan_settings.tools_only_per_day": "Skeny jen nástroji na projekt a den",
  "scan_settings.tools_only_per_day_help":
    "Počítají se zvlášť od ručních skenů, protože nevolají žádný model a nic nestojí.",
  "scan_settings.reverify_per_day": "Opětovná ověření na projekt a den",
  "scan_settings.reverify_per_day_help": "Žádosti o nové prozkoumání nálezu.",
  "scan_settings.sec_sandbox": "Sandbox",
  "scan_settings.sec_sandbox_hint": "Izolované testy a síť, kam smí krok instalace.",
  "scan_settings.isolated_tests": "Izolované testy",
  "scan_settings.isolated_tests_help":
    "Napsat a spustit test, který nález prokáže, v kontejneru bez sítě.",
  "scan_settings.egress_hosts": "Povolené servery pro instalaci závislostí",
  "scan_settings.egress_hosts_help":
    "Jeden název serveru na řádek, například registry.npmjs.org. Nic jiného není z kroku instalace dostupné.",
  "scan_settings.egress_hosts_odd": "Tyto položky nevypadají jako prosté názvy serverů: {hosts}",
  "scan_settings.egress_note":
    "Tyto servery používá jen krok instalace. Build, testy a analyzátory nemají žádnou síť.",
  "scan_settings.sec_decision": "Rozhodovací vrstva",
  "scan_settings.sec_decision_hint":
    "Volitelný model, který jen přeřazuje první průchod. Režim lze nastavit pro každý projekt zvlášť.",
  "scan_settings.decision_mode": "Výchozí režim",
  "scan_settings.decision_off": "Vypnuto",
  "scan_settings.decision_shadow": "Stínový",
  "scan_settings.decision_active": "Aktivní",
  "scan_settings.decision_off_help": "Rozhodovací otázky se nekladou.",
  "scan_settings.decision_shadow_help":
    "Otázky se kladou a zaznamenávají, ale pořadí nemění. Použijte k měření.",
  "scan_settings.decision_active_help":
    "Odpovědi přeřazují první průchod. Povoleno jen po splnění benchmarkové brány pro daný model.",
  "scan_settings.sec_privacy": "Ladicí log",
  "scan_settings.sec_privacy_hint": "Volitelné ukládání požadavků a odpovědí LLM pro ladění.",
  "scan_settings.debug_days": "Uchovávat obsah volání LLM (dny)",
  "scan_settings.debug_days_help": "0 vypne ladicí log. Maximum je 90.",
  "scan_settings.debug_warning":
    "Ladicí log ukládá zdrojový kód a výstup modelu do databáze, dokud nevyprší. Nechte ho vypnutý, pokud právě neladíte.",

  // Reasons added by the stage-2 methods
  "reasons2.https_required": "Použijte adresu https.",
  "reasons2.private_address": "Adresa je v privátní síti. Nejdřív povolte privátní sítě.",
  "reasons2.invalid_cron": "Toto není platný výraz cron s pěti poli.",
  "reasons2.too_frequent": "Plán smí běžet nejvýše jednou za 15 minut.",
  "reasons2.invalid_time_zone":
    "Neznámé časové pásmo. Použijte název IANA, například Europe/Prague.",
  "reasons2.out_of_range": "Hodnota je mimo povolený rozsah.",
  "reasons2.conflict": "Koliduje to se současným stavem.",
  "reasons2.too_many": "Takových položek už je příliš mnoho.",
  "reasons2.not_supported": "Zde to není podporováno.",
  "reasons2.gate_not_passed": "Benchmarková brána pro tento model zatím nebyla splněna.",
  "reasons2.invalid_scope": "Rozsah není pro tento druh registru platný.",
  "reasons2.unusable_model": "Vybraný model je vypnutý nebo neexistuje.",
  "reasons2.missing_capability": "Vybraný model nemá schopnost, kterou tato skupina potřebuje.",
  "reasons2.benchmark_gate": "Benchmarková brána pro tento model zatím nebyla splněna.",
  "reasons2.needs_tools":
    "Vybraný model nepodporuje volání nástrojů, která tato skupina potřebuje.",
  "reasons2.needs_json_schema":
    "Vybraný model nepodporuje strukturovaný výstup (JSON schema), který tato skupina potřebuje.",
  "reasons2.model_disabled": "Vybraný model je vypnutý.",
  "reasons2.unknown_model": "Vybraný model neexistuje.",
  "reasons2.wrong_model_kind":
    "Vybraný model je rozhodovací, a slouží tedy jen v části rozhodovacího modelu, nebo jde o chatovací model tam, kde je potřeba rozhodovací.",
  "reasons2.no_decision_endpoint":
    "Tento poskytovatel nemá rozhodovací rozhraní, jeho modely proto nemohou být rozhodovací.",
  "reasons2.not_openrouter": "Ceny lze importovat jen z konektoru OpenRouter.",
  "reasons2.section_not_allowed": "Žádost o změnu se nesmí týkat této sekce.",
  "reasons2.duplicate_id": "Dvě položky mají stejné id.",
  "reasons2.invalid_id": "Id položky není platné.",
  "reasons2.not_allowed_for_group": "Toto nastavení pro tuto skupinu agentů není k dispozici.",
  "reasons2.missing_model": "Vyberte alespoň jeden model.",
  "reasons2.no_usable_models": "Pro požadované skupiny není nastaven žádný použitelný model.",
  "reasons2.connector_out":
    "Model je mimo provoz kvůli svému poskytovateli. Vraťte do provozu poskytovatele.",
  "reasons2.in_use_as_decision_model":
    "Tento model je rozhodovací model. Nejdřív vyberte jiný rozhodovací model nebo ho zrušte.",
  "reasons2.no_decision_model":
    "Rozhodovací model není nastaven nebo je mimo provoz, takže nemůže rozhodovat.",
  "reasons2.not_a_decision_model": "Tady lze vybrat jen rozhodovací model.",
  "reasons2.decision_model_section": "Rozhodovací model se nastavuje ve vlastní sekci.",
  "reasons2.unpriced": "Model zatím nemá cenu. Nejdřív ji zadejte.",

  // Project settings navigation
  "scan_settings.nav_label": "Nastavení projektu",
  "scan_settings.nav_general": "Obecné",
  "scan_settings.project_scanning_title": "Skenování",
  "scan_settings.project_schedules_title": "Plány",
  "scan_settings.discard": "Zahodit změny",
  "scan_settings.edit": "Upravit",
  "scan_settings.reauth_note": "Uložení vás požádá o opětovné potvrzení identity.",

  // Project › Scanning
  "scan_settings.summary_title": "Konfigurace skenování",
  "scan_settings.summary_text":
    "Co použije příští sken tohoto projektu. Měnit to mohou jen administrátoři.",
  "scan_settings.sec_source": "Zdroj",
  "scan_settings.sec_source_text": "Která větev se skenuje a jak se zacházet se submoduly gitu.",
  "scan_settings.branch": "Větev",
  "scan_settings.branch_help": "Prázdné skenuje výchozí větev projektu ({branch}).",
  "scan_settings.submodules": "Submoduly",
  "scan_settings.submodules_list": "Nestahovat, vypsat jako neskenované",
  "scan_settings.submodules_fetch": "Stáhnout submoduly hostované na GitHubu",
  "scan_settings.submodules_list_help":
    "Submoduly se ve skenu vypíšou jako neskenované. Nic se z nich nestahuje.",
  "scan_settings.submodules_fetch_help":
    "Submoduly na github.com se stáhnou a naskenují s použitím přístupu projektu na GitHub. Jiné servery se nikdy nekontaktují.",
  "scan_settings.sec_limits": "Limity",
  "scan_settings.sec_limits_text":
    "Prázdná pole používají globální nastavení, zobrazené pod každým polem.",
  "scan_settings.inherited": "Zděděno: {value}",
  "scan_settings.inherit": "Zdědit",
  "scan_settings.on": "Zapnuto",
  "scan_settings.off": "Vypnuto",
  "scan_settings.no_limit": "bez limitu",
  "scan_settings.minutes": "{count} min",
  "scan_settings.sec_verification": "Ověřování",
  "scan_settings.sec_verification_text": "Jak se nálezy ověřují.",
  "scan_settings.gate_passed": "Benchmarková brána splněna",
  "scan_settings.gate_not_passed": "Benchmarková brána nesplněna",
  "scan_settings.decision_gate_help":
    "Aktivní režim vyžaduje běh benchmarku, který ukáže, že rozhodovací model nedegraduje skutečné chyby.",
  "scan_settings.decision_gate_warning":
    "Aktivní režim se odmítne, dokud benchmarková brána nebude splněna. K měření použijte stínový režim.",
  "scan_settings.sec_install": "Instalace a build",
  "scan_settings.sec_install_text": "Jak se v sandboxu instalují závislosti a staví projekt.",
  "scan_settings.install_mode": "Krok instalace",
  "scan_settings.build_mode": "Krok buildu",
  "scan_settings.mode_auto": "Automaticky",
  "scan_settings.mode_skip": "Přeskočit",
  "scan_settings.mode_custom": "Vlastní příkaz",
  "scan_settings.install_mode_auto_help":
    "Skener rozpozná správce balíčků a nainstaluje závislosti.",
  "scan_settings.install_mode_skip_help": "Bez instalace. Závislosti nejsou skenu k dispozici.",
  "scan_settings.install_mode_custom_help": "Spustí váš příkaz v sandboxu. Spouští kód.",
  "scan_settings.build_mode_auto_help": "Skener rozpozná příkaz buildu, pokud existuje.",
  "scan_settings.build_mode_skip_help": "Bez buildu.",
  "scan_settings.build_mode_custom_help": "Spustí váš příkaz v sandboxu. Spouští kód.",
  "scan_settings.install_command": "Příkaz instalace",
  "scan_settings.build_command": "Příkaz buildu",
  "scan_settings.command_credential_warning":
    "Vypadá to, že obsahuje přihlašovací údaje. Příkazy se ukládají jako prostý text a vidí je administrátoři projektu: token ani heslo sem nikdy nevkládejte. Pro zdroje balíčků s přihlášením použijte níže privátní registry.",
  "scan_settings.no_credentials_in_commands":
    "Do příkazů nevkládejte přihlašovací údaje. Pro zdroje balíčků s přihlášením použijte níže privátní registry.",
  "scan_settings.ignore_scripts": "Ignorovat instalační skripty",
  "scan_settings.ignore_scripts_help":
    "Instalovat s vypnutými skripty (například npm --ignore-scripts). Bezpečnější, ale některé balíčky své skripty potřebují.",
  "scan_settings.extra_egress": "Další povolené servery",
  "scan_settings.extra_egress_help":
    "Jeden název serveru na řádek, přidá se ke globálnímu seznamu pro krok instalace tohoto projektu.",
  "scan_settings.custom_confirm_title": "Uložit vlastní příkaz?",
  "scan_settings.custom_confirm_text":
    "Vlastní příkazy instalace a buildu spouštějí v sandboxu kód z konfigurace tohoto projektu. Uložení vás požádá o potvrzení identity.",
  "scan_settings.custom_confirm_action": "Uložit a potvrdit",
  "scan_settings.sec_priority": "Priority",
  "scan_settings.sec_priority_text": "Kam se sken podívá až nakonec, když je rozpočet omezený.",
  "scan_settings.deprioritised": "Odsunuté cesty",
  "scan_settings.deprioritised_help":
    "Jeden glob na řádek, například docs/** nebo examples/**. Tyto cesty se zkoumají jako poslední a nevynechávají se.",

  // Model overrides
  "scan_settings.models_title": "Modely",
  "scan_settings.models_text":
    "Každá skupina používá globální modely, pokud je projekt nepřepíše. Přepsání platí pro každý sken tohoto projektu.",
  "scan_settings.models_load_error": "Konfiguraci modelů se nepodařilo načíst.",
  "scan_settings.source_project": "Přepsání projektu",
  "scan_settings.source_global": "Globální",
  "scan_settings.source_none": "Nenastaveno",
  "scan_settings.no_models_configured": "Není nastaven žádný model.",
  "scan_settings.override_create": "Přepsat",
  "scan_settings.override_edit": "Upravit přepsání",
  "scan_settings.override_reset": "Zpět na globální",
  "scan_settings.override_reset_title": "Použít pro {group} globální modely?",
  "scan_settings.override_reset_text": "Vlastní seznam projektu pro tuto skupinu se odstraní.",
  "scan_settings.override_removed": "Přepsání je odstraněno.",
  "scan_settings.override_title": "Přepsat {group} pro tento projekt",
  "scan_settings.override_text": "Seznam vychází z globální konfigurace.",
  "scan_settings.group_problem": "Problém: {problem}",
  "scan_settings.problem_not_configured":
    "Tato skupina nemá žádnou konfiguraci, takže ji skeny nemohou použít.",
  "scan_settings.problem_no_usable_model":
    "Žádný z jejích modelů není použitelný (je vypnutý nebo patří vypnutému konektoru).",
  "scan_settings.problem_missing_model": "Nastavený model už neexistuje.",

  // Registries
  "scan_settings.registries_title": "Privátní registry",
  "scan_settings.registries_text":
    "Zdroje balíčků, které vyžadují token. Token se dostane jen do kroku instalace skenu.",
  "scan_settings.registries_empty": "Žádný privátní registr. Veřejné balíčky ho nepotřebují.",
  "scan_settings.registries_load_error": "Registry se nepodařilo načíst.",
  "scan_settings.registries_full": "Nejvýše {max} registrů na projekt.",
  "scan_settings.registry_add": "Přidat registr",
  "scan_settings.registry_new_title": "Přidat privátní registr",
  "scan_settings.registry_edit_title": "Upravit privátní registr",
  "scan_settings.registry_form_text":
    "Adresa se přidá mezi povolené servery kroku instalace; token se posílá jen tam.",
  "scan_settings.registry_kind": "Druh",
  "scan_settings.registry_npm": "Registr npm",
  "scan_settings.registry_go_proxy": "Proxy modulů Go",
  "scan_settings.registry_url": "Adresa",
  "scan_settings.registry_url_help": "Jen https, bez přihlašovacích údajů, dotazu a fragmentu.",
  "scan_settings.registry_scope_npm": "Rozsah (scope)",
  "scan_settings.registry_scope_go": "Vzor cesty modulu",
  "scan_settings.registry_scope_npm_help":
    "Například @acme. Prázdné použije tento registr pro všechny balíčky.",
  "scan_settings.registry_scope_go_help": "Povinné, například git.acme.example/*.",
  "scan_settings.registry_all_packages": "Všechny balíčky",
  "scan_settings.registry_token": "Token",
  "scan_settings.registry_token_help": "Uloží se zašifrovaný a už se nezobrazí.",
  "scan_settings.registry_token_stored":
    "Je uložený token končící na {hint}. Ponechte prázdné, aby zůstal.",
  "scan_settings.registry_token_hint": "Token končící na {hint}",
  "scan_settings.registry_no_token": "Bez tokenu (veřejný zdroj)",
  "scan_settings.registry_remove_token": "Odstranit uložený token",
  "scan_settings.registry_token_cleared":
    "Změnili jste adresu, druh nebo rozsah a nezadali nový token: uložený token se odstraní, aby nikdy nenásledoval změněnou adresu.",
  "scan_settings.registry_token_warning":
    "Použijte token jen pro čtení, určený výhradně pro skener. Instalační skripty závislostí ho mohou číst, dokud krok instalace běží.",
  "scan_settings.show_token": "Zobrazit token",
  "scan_settings.hide_token": "Skrýt token",
  "scan_settings.registry_saved": "Registr je uložen.",
  "scan_settings.registry_deleted": "Registr je smazán.",
  "scan_settings.registry_actions": "Akce registru {url}",
  "scan_settings.registry_delete_title": "Smazat tento registr?",
  "scan_settings.registry_delete_text": "{url} a jeho uložený token se odstraní.",

  // Verdict cache
  "scan_settings.cache_title": "Cache verdiktů",
  "scan_settings.cache_text":
    "Verdikty dřívějších skenů se znovu použijí, pokud se nezměnil kód ani model hrozeb. Smažte je, abyste vynutili nové posouzení.",
  "scan_settings.cache_action": "Vymazat cache verdiktů",
  "scan_settings.cache_confirm_title": "Vymazat cache verdiktů?",
  "scan_settings.cache_confirm_text":
    "Další sken znovu prozkoumá každého kandidáta, což stojí víc. Uložení vás požádá o potvrzení identity.",
  "scan_settings.cache_cleared": "Cache vymazána. Odstraněno záznamů: {count}.",

  // Schedules
  "scan_settings.schedules_text":
    "Plánované skeny používají konfiguraci skenování projektu. Plán se nespustí, dokud běží jiný sken stejné větve.",
  "scan_settings.schedules_load_error": "Plány se nepodařilo načíst.",
  "scan_settings.schedules_empty_title": "Žádný plán",
  "scan_settings.schedules_empty_text": "Přidejte plán, aby se projekt skenoval pravidelně.",
  "scan_settings.schedule_add": "Přidat plán",
  "scan_settings.schedule_new_title": "Nový plán",
  "scan_settings.schedule_edit_title": "Upravit plán",
  "scan_settings.schedule_form_text": "Standardní výraz cron s pěti poli a časové pásmo.",
  "scan_settings.schedule_saved": "Plán je uložen.",
  "scan_settings.schedule_deleted": "Plán je smazán.",
  "scan_settings.schedule_actions": "Akce plánu {cron}",
  "scan_settings.schedule_delete_title": "Smazat tento plán?",
  "scan_settings.schedule_delete_text":
    "Žádné další skeny se z něj nespustí. Dřívější skeny zůstanou.",
  "scan_settings.schedule_paused": "Pozastaveno",
  "scan_settings.schedule_enabled": "Zapnuto",
  "scan_settings.schedule_enabled_help": "Pozastavený plán si nechá nastavení, ale nespouští se.",
  "scan_settings.schedule_branch": "Větev",
  "scan_settings.schedule_branch_help": "Prázdné použije větev skenování projektu ({branch}).",
  "scan_settings.cron": "Výraz cron",
  "scan_settings.cron_help": "minuta hodina den-v-měsíci měsíc den-v-týdnu, například 0 2 * * *.",
  "scan_settings.cron_presets": "Příklady",
  "scan_settings.preset_daily": "Denně 02:00",
  "scan_settings.preset_weekdays": "Pracovní dny 06:00",
  "scan_settings.preset_weekly": "Pondělí 03:00",
  "scan_settings.preset_monthly": "1. v měsíci 04:00",
  "scan_settings.cron_invalid": "Neplatný výraz cron.",
  "scan_settings.cron_every_minute": "Každou minutu",
  "scan_settings.cron_every_n_minutes": "Každých {n} minut",
  "scan_settings.cron_hourly": "Každou hodinu v {minute}. minutě",
  "scan_settings.cron_every_n_hours": "Každých {n} hodin v {minute}. minutě",
  "scan_settings.cron_daily": "Každý den v {time}",
  "scan_settings.cron_weekdays": "Od pondělí do pátku v {time}",
  "scan_settings.cron_weekly": "Každý týden ({weekday}) v {time}",
  "scan_settings.cron_monthly": "{day}. den každého měsíce v {time}",
  "scan_settings.cron_custom": "Vlastní plán ({fields})",
  "scan_settings.next_runs": "Další běhy",
  "scan_settings.next_runs_preview": "Další běhy (časové pásmo {tz}). Přesné časy určuje server.",
  "scan_settings.no_next_runs": "Žádné, dokud je pozastaveno",
  "scan_settings.last_run": "Poslední běh",
  "scan_settings.never_run": "Nikdy",
  "scan_settings.time_zone": "Časové pásmo",
  "scan_settings.time_zone_help": "Název IANA, například Europe/Prague nebo UTC.",
  "scan_settings.use_browser_tz": "Použít {tz}",
  "reasons2.out_of_rotation":
    "Tento model je trvale mimo provoz (poskytovatel ho odmítá). Nejdřív ho vraťte do provozu nebo vyberte jiný.",
  "reasons2.used_by_project_override": "Používá ho vlastní nastavení modelů některého projektu.",
};
