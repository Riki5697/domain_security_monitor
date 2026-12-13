# Database
Il database SQLite è composto tra 3 entità:
- `scans`: Memorizza i risultati delle scansioni dei domini.
- `baselines`: Memorizza le Baseline approvate.
- `drift_events`: Memorizza le variazioni individuate confrontando le scansioni con le Baseline.

Da notare soprattuto la presenza degli INDEX per velocizzare la ricerca nelle entità di cui sopra:
- `idx_scans_domain_date`: Index sulla tabella *scans*.
- `idx_baselines_domain_active`: Index sulla tabella *baselines*.
- `idx_events_domain_status`: Index sulla tabella *drift_events*.

## Schema Logico
- *scans*(**id**, domain, scanned_at, scan_json, drift_count, tls_days_remaining)
- *baselines*(**id**, domain, version, approved_at, source_scan_id, snapshot_json, is_active, note, *source_scan_id*)
- *drift_events*(**id**, domain, baseline_id, field_key, old_value_json, new_value_json, severity, status, first_detected, last_seen, occurrences, latest_scan_id, *baseline_id*, *latest_scan_id*)

Segnalando che:
- `source_scan_id`: è la Foreign Key di *baselines* di **scans(id)**
- `baseline_id`: è la Foreign Key di *drift_events* di **baselines(id)**
- `latest_scan_id`: è la Foreign Key di *drift_events* che si riferisce a **scans(id)**

## Query
Per info sulle query andare su `storage.py`.
