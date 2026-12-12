#SQLite per salvare le Baseline e le Drift Detection
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "domain_security_monitor.sqlite3"

#Restituisce la data e l'ora attuali in formato UTC
def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

#Crea la cartella data se non esiste e apre una connessione al database SQLite
def get_connection() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")  #Attiva il controllo dei collegamenti tra le tabelle
    return conn

#Gestisce la connessione: salva le modifiche se tutto va bene, altrimenti annulla le operazioni
#Alla fine chiude sempre la connessione al database
@contextmanager
def db_connection():
    """Fornisce una connessione SQLite e ne gestisce salvataggio, annullamento e chiusura."""
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

#Crea il database, le tabelle e gli indici necessari, se non esistono già
def init_db() -> None:
    #La tabella scans memorizza le scansioni effettuate sui domini
    #La tabella baselines conserva le configurazioni approvate come riferimento
    #La tabella drift_events registra le differenze rilevate rispetto alle baseline
    #Gli indici velocizzano le ricerche più frequenti nel database
    with db_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                scan_json TEXT NOT NULL,
                drift_count INTEGER NOT NULL DEFAULT 0,
                tls_days_remaining INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_scans_domain_date
                ON scans(domain, scanned_at DESC);

            CREATE TABLE IF NOT EXISTS baselines (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                version INTEGER NOT NULL,
                approved_at TEXT NOT NULL,
                source_scan_id INTEGER NOT NULL,
                snapshot_json TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                note TEXT,
                FOREIGN KEY(source_scan_id) REFERENCES scans(id)
            );

            CREATE INDEX IF NOT EXISTS idx_baselines_domain_active
                ON baselines(domain, is_active);

            CREATE TABLE IF NOT EXISTS drift_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                baseline_id INTEGER NOT NULL,
                field_key TEXT NOT NULL,
                old_value_json TEXT,
                new_value_json TEXT,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                first_detected TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                occurrences INTEGER NOT NULL DEFAULT 1,
                latest_scan_id INTEGER NOT NULL,
                FOREIGN KEY(baseline_id) REFERENCES baselines(id),
                FOREIGN KEY(latest_scan_id) REFERENCES scans(id)
            );

            CREATE INDEX IF NOT EXISTS idx_events_domain_status
                ON drift_events(domain, status, last_seen DESC);
            """
        )

#Salva nel database i risultati di una scansione e restituisce il suo ID
def save_scan(domain: str, scan: dict[str, Any], drift_count: int = 0) -> int:
    # Recupera il numero di giorni mancanti alla scadenza del certificato TLS
    tls_days = scan.get("tls", {}).get("days_remaining")
    scanned_at = scan.get("scanned_at") or utc_now()
    with db_connection() as conn:
        cursor = conn.execute(
            """INSERT INTO scans(domain, scanned_at, scan_json, drift_count, tls_days_remaining)
               VALUES (?, ?, ?, ?, ?)""",
            (domain, scanned_at, json.dumps(scan, ensure_ascii=False), drift_count, tls_days),
        )
        return int(cursor.lastrowid)

#Cerca una scansione tramite il suo ID e restituisce tutti i dati in formato dizionario
def get_scan(scan_id: int) -> dict[str, Any] | None:
    with db_connection() as conn:
        row = conn.execute("SELECT scan_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not row:
        return None
    return json.loads(row["scan_json"])

#Restituisce tutte le informazioni della riga relativa a una scansione
def get_scan_row(scan_id: int) -> dict[str, Any] | None:
    with db_connection() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return dict(row) if row else None

#Restituisce le scansioni di un dominio, dalla più recente alla meno recente
#Il numero massimo di risultati è stabilito dal parametro limit (50 per impostazione predefinita)
def list_scans(domain: str, limit: int = 50) -> list[dict[str, Any]]:
    with db_connection() as conn:
        rows = conn.execute(
            """SELECT id, domain, scanned_at, drift_count, tls_days_remaining
               FROM scans WHERE domain = ? ORDER BY scanned_at DESC LIMIT ?""",(domain, limit),).fetchall()
    return [dict(row) for row in rows]

#Restituisce la scansione più recente effettuata sul dominio indicato
def get_latest_scan_row(domain: str) -> dict[str, Any] | None:
    with db_connection() as conn:
        row = conn.execute(
            "SELECT * FROM scans WHERE domain = ? ORDER BY scanned_at DESC, id DESC LIMIT 1",(domain,),).fetchone()
    return dict(row) if row else None

#Restituisce la baseline attiva del dominio, usata come riferimento per confrontare le nuove scansioni
def get_active_baseline(domain: str) -> dict[str, Any] | None:
    with db_connection() as conn:
        row = conn.execute(
            """SELECT * FROM baselines WHERE domain = ? AND is_active = 1
               ORDER BY version DESC LIMIT 1""",
            (domain,),
        ).fetchone()
    if not row:
        return None
    # Converte i dati della riga in un dizionario e il contenuto JSON in un oggetto Python
    result = dict(row)
    result["snapshot"] = json.loads(result.pop("snapshot_json"))
    return result

#Restituisce tutte le baseline salvate per il dominio, ordinate dalla versione più recente
def list_baselines(domain: str) -> list[dict[str, Any]]:
    with db_connection() as conn:
        rows = conn.execute(
            """SELECT id, domain, version, approved_at, source_scan_id, is_active, note
               FROM baselines WHERE domain = ? ORDER BY version DESC""",(domain,),).fetchall()
    return [dict(row) for row in rows]

#Approva una scansione come nuova baseline e restituisce l'ID della baseline creata
#Prima disattiva la vecchia baseline attiva e assegna alla nuova un numero di versione progressivo
def approve_baseline(domain: str, scan_id: int, note: str = "") -> int:
    scan = get_scan(scan_id)
    if scan is None:
        raise ValueError("La scansione selezionata non esiste.")

    with db_connection() as conn:
        #Disattiva la baseline precedente, così per il dominio ne rimane una sola attiva
        conn.execute("UPDATE baselines SET is_active = 0 WHERE domain = ?", (domain,))
        row = conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS max_version FROM baselines WHERE domain = ?",(domain,),).fetchone()
        version = int(row["max_version"]) + 1
        cursor = conn.execute(
            """INSERT INTO baselines
               (domain, version, approved_at, source_scan_id, snapshot_json, is_active, note)
               VALUES (?, ?, ?, ?, ?, 1, ?)""",
            (
                domain,
                version,
                utc_now(),
                scan_id,
                json.dumps(scan, ensure_ascii=False),
                note.strip() or None,
            ),
        )
        return int(cursor.lastrowid)


#Salva gli eventi di drift rilevati confrontando una scansione con la baseline attiva
#Aggiorna gli eventi già presenti, crea quelli nuovi e chiude quelli non più rilevati
def save_drift_events(domain: str, baseline_id: int, scan_id: int,
                      changes: list[dict[str, Any]], comparable_keys: set[str]) -> None:
    """Inserisce o aggiorna gli eventi aperti e risolve quelli di drift non più presenti."""
    #Memorizza l'orario corrente e prepara l'elenco dei campi che risultano cambiati.
    now = utc_now()
    changed_keys = {item["field_key"] for item in changes}

    with db_connection() as conn:
        #Se lo stesso campo presenta un nuovo valore diverso, chiude il precedente evento aperto come superato
        for item in changes:
            conn.execute(
                """UPDATE drift_events SET status = 'superseded'
                   WHERE domain = ? AND baseline_id = ? AND field_key = ? AND status = 'open'
                     AND COALESCE(new_value_json, '') != COALESCE(?, '')""",
                (
                    domain,
                    baseline_id,
                    item["field_key"],
                    json.dumps(item.get("new_value"), ensure_ascii=False, sort_keys=True),
                ),
            )

            #Converte i valori precedenti e nuovi in JSON per poterli salvare e confrontare nel database
            new_json = json.dumps(item.get("new_value"), ensure_ascii=False, sort_keys=True)
            old_json = json.dumps(item.get("old_value"), ensure_ascii=False, sort_keys=True)
            existing = conn.execute(
                """SELECT id FROM drift_events
                   WHERE domain = ? AND baseline_id = ? AND field_key = ?
                     AND status = 'open' AND COALESCE(new_value_json, '') = ?
                   ORDER BY id DESC LIMIT 1""",
                (domain, baseline_id, item["field_key"], new_json),
            ).fetchone()

            #Se esiste già un evento aperto con lo stesso nuovo valore, aggiorna data e numero di occorrenze
            if existing:
                conn.execute(
                    """UPDATE drift_events
                       SET last_seen = ?, occurrences = occurrences + 1,
                           latest_scan_id = ?, severity = ?
                       WHERE id = ?""",
                    (now, scan_id, item["severity"], existing["id"]),
                )
            else:
                #Se non esiste un evento uguale, ne registra uno nuovo con stato open
                conn.execute(
                    """INSERT INTO drift_events
                       (domain, baseline_id, field_key, old_value_json, new_value_json,
                        severity, status, first_detected, last_seen, occurrences, latest_scan_id)
                       VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, 1, ?)""",
                    (
                        domain, baseline_id, item["field_key"], old_json, new_json,
                        item["severity"], now, now, scan_id,
                    ),
                )

        #Cerca gli eventi ancora aperti: se un campo è tornato al valore della baseline, l'evento viene risolto
        open_rows = conn.execute(
            """SELECT id, field_key FROM drift_events
               WHERE domain = ? AND baseline_id = ? AND status = 'open'""",
            (domain, baseline_id),
        ).fetchall()
        for row in open_rows:
            #Risolve l'evento solo se la scansione è riuscita davvero a confrontare quel campo
            if row["field_key"] in comparable_keys and row["field_key"] not in changed_keys:
                conn.execute(
                    "UPDATE drift_events SET status = 'resolved', last_seen = ? WHERE id = ?",
                    (now, row["id"]),
                )


#Restituisce gli eventi di drift di un dominio con la possibilità di filtrare per stato
def list_drift_events(domain: str, limit: int = 200) -> list[dict[str, Any]]:
    query = """SELECT e.*, b.version AS baseline_version
               FROM drift_events e JOIN baselines b ON b.id = e.baseline_id
               WHERE e.domain = ? 
               ORDER BY e.last_seen DESC LIMIT ?"""
    params: list[Any] = [domain,limit]

    with db_connection() as conn:
        rows = conn.execute(query, params).fetchall()
    
    results = []
    for row in rows:
        item = dict(row)
        item["old_value"] = json.loads(item.pop("old_value_json")) if item["old_value_json"] else None
        item["new_value"] = json.loads(item.pop("new_value_json")) if item["new_value_json"] else None
        results.append(item)
    return results


#Aggiorna lo stato di un evento di drift dopo la revisione dell'utente
def update_drift_status(event_id: int, status: str) -> None:
    # Accetta soltanto gli stati previsti dall'applicazione.
    allowed = {"open", "reviewed", "accepted", "resolved", "superseded"}
    if status not in allowed:
        raise ValueError("Stato non valido.")
    with db_connection() as conn:
        conn.execute(
            "UPDATE drift_events SET status = ?, last_seen = ? WHERE id = ?",
            (status, utc_now(), event_id),
        )