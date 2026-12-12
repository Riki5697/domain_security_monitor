#Interfaccia Streamlit per controllare i domini
from __future__ import annotations

import json
from datetime import datetime
from typing import Any

import pandas as pd
import streamlit as st

#Importo le funzioni da storage.py e scanner.py
from scanner import (
    DEFAULT_DKIM_SELECTORS,
    ScanError,
    collect_domain,
    compare_snapshots,
    normalize_domain,
)
from storage import (
    approve_baseline,
    get_active_baseline,
    get_scan,
    init_db,
    list_baselines,
    list_drift_events,
    list_scans,
    save_drift_events,
    save_scan,
    update_drift_status,
)

#Imposta titolo, icona e disposizione della dashboard e inizializza il database locale
st.set_page_config(
    page_title="Domain Security Monitor",
    layout="wide",
)
init_db()

st.title("Domain Security Monitor")
st.caption("Security Baseline & Drift Detection · Verifiche esterne DNS, HTTP/HTTPS e TLS")
st.info(
    "Usa questo strumento soltanto su domini pubblici che sei autorizzato a verificare."
    "Le scansioni dalla dashboard sono manuali."
    "Non analizza dispositivi o reti interne."
)

#Creo Sidebar
#Raccoglie i parametri condivisi dalle varie schede: dominio, DKIM e soglia TLS
with st.sidebar:
    st.header("Configurazione scansione")
    raw_domain = st.text_input(
        "Dominio",
        value=st.session_state.get("domain_input", ""),
        placeholder="example.com",
        help="Inserisci il dominio. Per un esempio puoi provare https://example.com.",
        key="domain_widget",
    )
    st.session_state["domain_input"] = raw_domain

    selectors_text = st.text_input(
        "Selettori DKIM da controllare",
        value=", ".join(DEFAULT_DKIM_SELECTORS),
        help="I selettori variano da organizzazione a organizzazione. Inserisci quelli comunicati dall'amministratore del dominio.",
    )
    # Trasforma la lista separata da virgole in un elenco pulito di selettori.
    dkim_selectors = [item.strip() for item in selectors_text.split(",") if item.strip()]

    tls_warning_days = st.slider(
        "Avviso certificato in scadenza (giorni)",
        min_value=7,
        max_value=90,
        value=30,
        step=1,
    )

#Divido i 4 schede le pagine
tabs = st.tabs(["Nuova scansione", "Risultati e storico", "Baseline", "Drift Detection"])

#Funzioni per rendere leggibili alcune info
def fmt_value(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)


def pretty_key(key: str) -> str:
    return key.replace("dns.", "DNS · ").replace("http.header.", "HTTP header · ").replace("tls.", "TLS · ").replace("mta_sts.", "MTA-STS · ")


def status_label(state: str) -> str:
    return {
        "present": "Presente",
        "absent": "Assente",
        "error": "Errore / non verificabile",
        "not_checked": "Non controllato",
        "invalid": "Non valido",
    }.get(state, state)


def show_scan(scan_id: int, widget_key_suffix: str) -> None:
    """Mostra i dettagli di una scansione salvata e permette di esportarla in formato JSON."""
    # Recupera dal database lo snapshot completo associato all'ID selezionato.
    scan = get_scan(scan_id)
    if not scan:
        st.warning("La scansione non è disponibile nel database.")
        return

    st.subheader(f"Risultati per {scan['domain']}")
    st.caption(f"Scansione: {scan.get('scanned_at', '—')} · ID #{scan_id}")

    # Evidenzia le informazioni principali del certificato e avvisa se è scaduto o in scadenza.
    tls = scan.get("tls", {})
    if tls.get("state") == "present":
        days = tls.get("days_remaining")
        c1, c2, c3 = st.columns(3)
        c1.metric("Verifica certificato", "Valida" if tls.get("verified") else "Non verificata")
        c2.metric("Versione TLS", tls.get("tls_version") or "—")
        c3.metric("Giorni alla scadenza", f"{days:.1f}" if isinstance(days, (int, float)) 
                                                        else "—")
        if isinstance(days, (int, float)):
            if days <= 0:
                st.error("Il certificato risulta scaduto.")
            elif days <= tls_warning_days:
                st.warning(f"Il certificato scade tra circa {days:.0f} giorni.")
            else:
                st.success("Non è stata rilevata una scadenza imminente del certificato.")
    else:
        st.warning(tls.get("details", "Certificato TLS non verificabile."))
        if tls.get("state") == "invalid":
            st.error("La verifica del certificato TLS è fallita: la deriva viene registrata quando esiste una baseline verificata.")

    #Raccoglie le osservazioni in una tabella aggiungendo delle descrizioni.
    observations = scan.get("observations", {})
    rows = []
    for key, observation in observations.items():
        rows.append({
            "Controllo": pretty_key(key),
            "Esito": status_label(observation.get("state", "—")),
            "Valore rilevato": fmt_value(observation.get("value")),
            "Dettagli": observation.get("details") or "",
        })
    if rows:
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

    #Mostra eventuali errori HTTP e indica che il controllo non segue i redirect.
    if scan.get("http", {}).get("error"):
        st.warning(f"Controllo HTTP: {scan['http']['error']}")
    if scan.get("http", {}).get("status_code"):
        st.caption(
            f"Risposta HTTPS iniziale: HTTP {scan['http']['status_code']} · "
            f"redirect non seguito: {scan['http'].get('redirect_location') or 'nessuno'}"
        )

    with st.expander("Dettagli DNS, email, TLS e note metodologiche"):
        st.json({
            "dns": scan.get("dns", {}),
            "email": scan.get("email", {}),
            "mta_sts_policy": scan.get("mta_sts_policy", {}),
            "tls": scan.get("tls", {}),
        })

    #Scaricare file JSON dello snapshot
    st.download_button(
        "Scarica questa scansione (JSON)",
        data=json.dumps(scan, ensure_ascii=False, indent=2),
        file_name=f"scan_{scan['domain']}_{scan_id}.json",
        mime="application/json",
        key=f"download_scan_{widget_key_suffix}_{scan_id}",
    )

#Interfacce relative alle scansioni

#Nuova Scansione
with tabs[0]:
    st.subheader("Esegui una nuova scansione")
    st.write(
        "Il programma raccoglie record DNS/email, header HTTP di sicurezza e informazioni "
        "sul certificato TLS. Se esiste una baseline approvata, confronta automaticamente "
        "la nuova scansione con essa."
    )
    if st.button("Avvia scansione", type="primary", width="stretch"):
        try:
            #Valida il dominio e avvia i controlli esterni mostrando un indicatore di attesa
            domain = normalize_domain(raw_domain)
            with st.spinner(f"Verifiche esterne in corso per {domain}…"):
                scan = collect_domain(domain, dkim_selectors=dkim_selectors)
                #Se disponibile, la baseline attiva viene usata per individuare le differenze
                active_baseline = get_active_baseline(domain)
                changes: list[dict[str, Any]] = []
                comparable_keys: set[str] = set()
                if active_baseline:
                    changes, comparable_keys = compare_snapshots(active_baseline["snapshot"], scan)
                #Salva lo snapshot e, solo in presenza di baseline, registra gli eventi di drift
                scan_id = save_scan(domain, scan, drift_count=len(changes))
                if active_baseline:
                    save_drift_events(
                        domain,
                        active_baseline["id"],
                        scan_id,
                        changes,
                        comparable_keys,
                    )
                #Memorizza i dati dell'ultima esecuzione per mostrarli subito sotto al pulsante
                st.session_state["last_domain"] = domain
                st.session_state["last_scan_id"] = scan_id
                st.session_state["last_drift_count"] = len(changes)
            st.success(f"Scansione completata e salvata con ID #{scan_id}.")
            if not active_baseline:
                st.info("Non esiste ancora una baseline approvata. Controlla i risultati e poi crea la prima baseline dalla scheda Baseline.")
            elif changes:
                st.warning(f"Rilevate {len(changes)} variazioni rispetto alla baseline attiva.")
            else:
                st.success("Nessuna variazione rilevata nei controlli confrontabili con la baseline.")
        except ScanError as exc:
            st.error(str(exc))
        except Exception as exc:
            st.error(f"La scansione non è stata completata: {type(exc).__name__}: {exc}")

    #Ripropone i risultati dell'ultima scansione relativa al dominio ancora selezionato
    last_scan_id = st.session_state.get("last_scan_id")
    try:
        current_domain_for_result = normalize_domain(raw_domain)
    except ScanError:
        current_domain_for_result = ""
    if last_scan_id and st.session_state.get("last_domain") == current_domain_for_result:
        st.divider()
        show_scan(int(last_scan_id), "new_scan_current")
    elif raw_domain.strip():
        # Se non c'è una scansione appena eseguita, mostra l'ultima già archiviata per quel dominio
        try:
            candidate = normalize_domain(raw_domain)
            existing = None
            scans = list_scans(candidate, limit=1)
            if scans:
                existing = scans[0]["id"]
            if existing:
                st.caption("Ultima scansione salvata per il dominio selezionato:")
                show_scan(int(existing), "new_scan_latest")
        except ScanError:
            pass


#Risultati e Storico
with tabs[1]:
    st.subheader("Risultati e storico delle scansioni")
    #Carica fino a 100 scansioni del dominio indicato
    try:
        selected_domain = normalize_domain(raw_domain)
        scan_rows = list_scans(selected_domain, limit=100)
    except ScanError:
        selected_domain, scan_rows = "", []

    if not selected_domain:
        st.info("Inserisci un dominio valido nella barra laterale.")
    elif not scan_rows:
        st.info("Non sono ancora presenti scansioni per questo dominio.")
    else:
        #Rinomina le colonne per la visualizzazione e mostra l'andamento nel tempo
        history_df = pd.DataFrame(scan_rows)
        history_df = history_df.rename(columns={
            "id": "ID",
            "domain": "Dominio",
            "scanned_at": "Data scansione (UTC)",
            "drift_count": "Variazioni rilevate",
            "tls_days_remaining": "Giorni alla scadenza TLS",
        })
        st.dataframe(history_df, width="stretch", hide_index=True)

        chart_df = pd.DataFrame(scan_rows).sort_values("scanned_at")
        chart_df["scanned_at"] = pd.to_datetime(chart_df["scanned_at"], errors="coerce")

        # Permette di selezionare una scansione storica e aprirne il dettaglio completo
        labels = {
            int(row["id"]): f"#{row['id']} · {row['scanned_at']} · {row['drift_count']} variazioni"
            for row in scan_rows
        }
        chosen_id = st.selectbox(
            "Apri una scansione precedente",
            options=list(labels.keys()),
            format_func=lambda value: labels[value],
        )
        show_scan(int(chosen_id), "history_selected")


#Baseline
with tabs[2]:
    st.subheader("Gestione Baseline")
    try:
        baseline_domain = normalize_domain(raw_domain)
    except ScanError:
        baseline_domain = ""

    if not baseline_domain:
        st.info("Inserisci un dominio valido nella barra laterale.")
    else:
        active = get_active_baseline(baseline_domain)
        if active:
            st.success(f"Baseline attiva: versione {active['version']} · approvata il {active['approved_at']}")
            if active.get("note"):
                st.caption(f"Nota: {active['note']}")
        else:
            st.warning("Nessuna baseline attiva per questo dominio.")

        #Consente di scegliere una scansione per impostarla come baseline attuale
        scans_for_baseline = list_scans(baseline_domain, limit=100)
        if scans_for_baseline:
            scan_labels = {
                int(row["id"]): f"#{row['id']} · {row['scanned_at']}"
                for row in scans_for_baseline
            }
            chosen_baseline_scan = st.selectbox(
                "Scansione da approvare come baseline",
                options=list(scan_labels.keys()),
                format_func=lambda value: scan_labels[value],
                key="baseline_scan_choice",
            )
            st.warning(
                "Approva una scansione soltanto dopo aver controllato che rappresenti una configurazione "
                "desiderata. La baseline è un riferimento, non una certificazione automatica di conformità."
            )
            if st.button("Approva scansione come nuova baseline", type="primary"):
                try:
                    #Registra la nuova versione e lascia nello storico le baseline precedenti.
                    new_id = approve_baseline(baseline_domain, int(chosen_baseline_scan), baseline_note)
                    st.success(f"Nuova baseline approvata (ID #{new_id}). Le versioni precedenti restano nello storico.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Impossibile approvare la baseline: {exc}")
        else:
            st.info("Esegui prima una scansione per poter creare una baseline.")

        #Elenca le versioni storiche, comprese quelle non più attive.
        baseline_rows = list_baselines(baseline_domain)
        if baseline_rows:
            st.markdown("**Versioni precedenti**")
            baseline_df = pd.DataFrame(baseline_rows).rename(columns={
                "id": "ID",
                "version": "Versione",
                "approved_at": "Approvata il (UTC)",
                "source_scan_id": "ID scansione sorgente",
                "is_active": "Attiva (1=sì)",
            })
            st.dataframe(baseline_df, width="stretch", hide_index=True)


#Drift Detection
with tabs[3]:
    st.subheader("Drift Detection")
    #Mostra gli eventi rispetto alla baseline attiva e permette di filtrarli per stato
    try:
        drift_domain = normalize_domain(raw_domain)
    except ScanError:
        drift_domain = ""

    if not drift_domain:
        st.info("Inserisci un dominio valido nella barra laterale.")
    else:
        active = get_active_baseline(drift_domain)
        if not active:
            st.info("Per rilevare le derive devi prima approvare una baseline.")
        else:
            st.caption(f"Confronto rispetto alla baseline v{active['version']} · {active['approved_at']}")
            events = list_drift_events(drift_domain)
            if not events:
                st.success("Non ci sono eventi di drift")
            else:
                #Costruisce la tabella degli eventi, mostrando valori precedenti e attuali se c'e' una Drift Detection
                display_rows = []
                for event in events:
                    display_rows.append({
                        "ID": event["id"],
                        "Controllo": pretty_key(event["field_key"]),
                        "Priorità": event["severity"].upper(),
                        "Stato": event["status"],
                        "Valore baseline": fmt_value(event["old_value"]),
                        "Valore rilevato": fmt_value(event["new_value"]),
                        "Prima rilevazione": event["first_detected"],
                        "Ultima osservazione": event["last_seen"],
                        "Occorrenze": event["occurrences"],
                    })
                st.dataframe(pd.DataFrame(display_rows), width="stretch", hide_index=True)
                #Esporta l'elenco filtrato in CSV, compatibile con i programmi di foglio di calcolo
                st.download_button(
                    "Scarica eventi di drift (CSV)",
                    data=pd.DataFrame(display_rows).to_csv(index=False).encode("utf-8-sig"),
                    file_name=f"drift_{drift_domain}.csv",
                    mime="text/csv",
                )

                st.divider()
                #Permette di scegliere un evento e modificarne lo stato di gestione
                event_choices = {
                    int(event["id"]): f"#{event['id']} · {pretty_key(event['field_key'])} · {event['status']}"
                    for event in events
                }
                chosen_event = st.selectbox(
                    "Seleziona un evento per aggiornarne lo stato",
                    options=list(event_choices.keys()),
                    format_func=lambda value: event_choices[value],
                )
                new_status = st.selectbox(
                    "Nuovo stato",
                    options=["open", "reviewed", "accepted", "resolved"],
                    help="'accepted' indica una variazione riconosciuta come autorizzata; non aggiorna la baseline.",
                )
                if st.button("Aggiorna stato evento"):
                    #Aggiorna il record nel database e ricarica la dashboard con i dati aggiornati
                    update_drift_status(int(chosen_event), new_status)
                    st.success("Stato dell'evento aggiornato.")
                    st.rerun()