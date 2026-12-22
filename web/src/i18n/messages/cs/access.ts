import type { access as en } from "../en/access";

// Czech texts, namespace `access`. Typed against the English namespace.
export const access: Record<keyof typeof en, string> = {
  "access.title": "Přístup k repozitáři",
  "access.hint": "Zda token projektu k GitHubu přečte repozitář.",
  "access.state_unchecked": "Zatím nezkontrolováno",
  "access.state_ok": "Repozitář je čitelný",
  "access.state_token_invalid": "Token byl odmítnut",
  "access.state_repo_not_visible": "Repozitář není vidět",
  "access.state_rate_limited": "GitHub omezuje počet požadavků",
  "access.state_unreachable": "GitHub není dostupný",
  "access.text_unchecked": "Přístup zatím nebyl zkontrolován. Kontrola běží na pozadí.",
  "access.text_ok": "Token repozitář vidí.",
  "access.text_token_invalid": "GitHub token odmítl. Požádejte administrátora, aby ho vyměnil.",
  "access.text_token_expired":
    "Platnost tokenu skončila. Požádejte administrátora, aby ho vyměnil.",
  "access.text_missing_permission_or_approval":
    "Token k tomuto repozitáři nemá oprávnění, nebo čeká na schválení organizací.",
  "access.text_sso_required":
    "Organizace vyžaduje jednotné přihlášení (SSO) a token pro ni nebyl autorizován.",
  "access.text_repo_not_visible":
    "Token repozitář nevidí. Chybí oprávnění, nebo se čeká na schválení.",
  "access.text_rate_limited":
    "GitHub teď omezuje počet požadavků. Kontrola se zopakuje sama a skeny to neblokuje.",
  "access.text_unreachable":
    "GitHub se nepodařilo zastihnout. Kontrola se zopakuje sama a skeny to neblokuje.",
  "access.checked": "Zkontrolováno {when}",
  "access.never_checked": "Nikdy nezkontrolováno",
  "access.check": "Zkontrolovat znovu",
  "access.check_busy": "Kontroluji",
  "access.check_wait": "Znovu za {seconds} s",
  "access.check_queued": "Kontrola je zařazena. Výsledek se tu brzy objeví.",
  "access.check_already": "Kontrola tohoto projektu už čeká ve frontě.",
  "access.check_limit": "Příliš mnoho kontrol. Znovu to půjde za {seconds} s.",
  "access.check_no_credential": "Projekt nemá token ke GitHubu, který by šel zkontrolovat.",
  "access.check_reader_note": "Znovu zkontrolovat mohou jen řešitelé a administrátoři.",
  "access.admin_token": "Token: {name}",
  "access.admin_http": "GitHub odpověděl {status}",
  "access.expiry_warning": "Token vyprší {when}. Do té doby ho vyměňte.",
  "access.badge_failing": "Repozitář není dostupný",
  "access.badge_expiring": "Token brzy vyprší",
  "access.start_blocked": "Sken nelze spustit, dokud token repozitář nepřečte.",

  "access.cred_failing": "Projektů, které nepřečtou svůj repozitář: {count}",
  "access.cred_failing_one": "1 projekt nepřečte svůj repozitář",
  "access.cred_failing_title": "Projekty, kde token selhává",
  "access.cred_reported_expiry": "GitHub hlásí vypršení {date}",
  "access.cred_ok": "S tímto tokenem žádný projekt neselhává",

  "archived.tab_active": "Aktivní",
  "archived.tab_archived": "Archivované",
  "archived.title": "Archivované projekty",
  "archived.hint": "Pro všechny skryté. Projekt můžete obnovit, nebo ho smazat natrvalo.",
  "archived.search": "Hledat podle názvu, zkratky nebo repozitáře",
  "archived.empty_title": "Žádné archivované projekty",
  "archived.empty_text": "Projekty, které archivujete, se zobrazí tady.",
  "archived.no_results": "Hledání „{q}“ nic nenašlo.",
  "archived.load_error": "Archivované projekty se nepodařilo načíst.",
  "archived.archived_at": "Archivováno {when}",
  "archived.counts": "Skenů: {scans} · nálezů: {findings}",
  "archived.active_work": "Ještě běží sken nebo profilování",
  "archived.restore": "Obnovit",
  "archived.delete": "Smazat natrvalo",
  "archived.restore_title": "Obnovit projekt „{name}“?",
  "archived.restore_text":
    "Projekt se vrátí do seznamu. Plány zůstanou vypnuté, dokud je nezapnete, a přístup k repozitáři se zkontroluje znovu. Žádný sken se sám nespustí.",
  "archived.restored": "Projekt „{name}“ byl obnoven. Jeho plány jsou vypnuté.",
  "archived.delete_title": "Smazat projekt „{name}“ natrvalo?",
  "archived.delete_text": "Tohle nejde vrátit.",
  "archived.delete_removed_title": "Co se smaže",
  "archived.delete_removed":
    "Projekt s {scans} skeny a {findings} nálezy, verze profilu, modely hrozeb, členové, plány a nastavení skenů.",
  "archived.delete_kept_title": "Co zůstane",
  "archived.delete_kept": "Záznamy v auditním logu a součty útraty za LLM (bez vazby na projekt).",
  "archived.delete_active":
    "U projektu ještě běží sken nebo profilování. Zastavte ho nebo počkejte na konec a zkuste to znovu.",
  "archived.delete_confirm_label": "Pro potvrzení napište název projektu",
  "archived.delete_confirm_hint": "Napište přesně „{name}“.",
  "archived.delete_reauth": "Budete požádáni o potvrzení, že jste to vy.",
  "archived.delete_mismatch": "Název nesouhlasí.",
  "archived.deleted": "Projekt „{name}“ byl smazán.",
  "archived.page_of": "Strana {page} z {pages}",
};
