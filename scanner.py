#Scannerizzazione del dominio
from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
import requests

#Limiti di tempo per evitare richieste eccessivamente lunghe
HTTP_TIMEOUT = (4, 7)
DNS_TIMEOUT = 4.0
TLS_TIMEOUT = 5.0
MAX_MTA_STS_BYTES = 8192
USER_AGENT = "DomainSecurityBaselineMonitor/1.0 (authorized defensive checks)"

SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
]

#Selettori DKIM di default, se ne possono aggiungere altri
DEFAULT_DKIM_SELECTORS = ["selector1", "selector2", "default", "google", "mail"]


class ScanError(Exception):
    """Errore generato quando l'input o il dominio non è adatto alla scansione pubblica"""

#Valida e normalizza un dominio o URL, restituendo soltanto il nome host in formato IDNA
def normalize_domain(raw: str) -> str:
    value = (raw or "").strip()
    if not value:
        raise ScanError("Inserisci un dominio, ad esempio example.com.")

    if "://" not in value:
        value = "https://" + value
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ScanError("URL o porta non validi.") from exc
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ScanError("Sono ammessi solo domini o URL HTTP/HTTPS.")
    if parsed.username or parsed.password or port:
        raise ScanError("Inserisci solo il dominio, senza credenziali o porte.")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ScanError("Inserisci il solo dominio, senza percorsi, query o frammenti.")
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        raise ScanError("Nome di dominio non valido.")

    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScanError("Il nome di dominio non è valido.") from exc

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ScanError("Inserisci un nome di dominio, non un indirizzo IP.")

    if len(host) > 253 or "." not in host:
        raise ScanError("Inserisci un dominio pubblico completo, ad esempio example.com.")
    labels = host.split(".")
    label_pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if any(not label_pattern.fullmatch(label) for label in labels):
        raise ScanError("Il nome di dominio contiene un'etichetta non valida.")
    return host

#Crea un resolver DNS con i timeout configurati per questa scansione
def Resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_TIMEOUT
    return resolver

#Interroga un record DNS e restituisce stato e record trovati
def query_records(name: str, rdtype: str) -> tuple[str, list[Any], str | None]:
    #Distingue l'assenza del record da un problema di risoluzione DNS.
    try:
        answer = Resolver().resolve(name, rdtype, raise_on_no_answer=False)
        if answer.rrset is None:
            return "absent", [], None
        return "present", list(answer), None
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return "absent", [], None
    except (dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout, dns.exception.Timeout) as exc:
        return "error", [], f"Errore DNS ({type(exc).__name__})."
    except Exception as exc:
        return "error", [], f"Errore DNS ({type(exc).__name__})."

#Unisce e decodifica le parti di un record TXT in un singolo testo
def txt_text(rdata: Any) -> str:
    try:
        chunks = rdata.strings
        return b"".join(chunks).decode("utf-8", errors="replace")
    except Exception:
        return rdata.to_text().replace('" "', "").strip('"')

#Converte un record DNS nel formato testuale usato nei risultati della scansione
def format_record(rdata: Any, rdtype: str) -> str:
    if rdtype in {"A", "AAAA"}:
        return rdata.address
    if rdtype == "NS":
        return rdata.target.to_text().rstrip(".").lower()
    if rdtype == "MX":
        return f"{rdata.preference} {rdata.exchange.to_text().rstrip('.').lower()}"
    if rdtype == "CAA":
        return f'{rdata.flags} {rdata.tag} {rdata.value.decode("utf-8", errors="replace")}'
    if rdtype == "TXT":
        return txt_text(rdata)
    return rdata.to_text()

#Crea un'osservazione standard per un record DNS generico, con stato e valori normalizzati
def record_observation(name: str, rdtype: str, key: str, formatter: Any = None) -> tuple[dict[str, Any], list[str]]:
    state, records, error = query_records(name, rdtype)
    if state == "error":
        return {"state": "error", "value": None, "details": error}, []
    values = [formatter(r) if formatter else format_record(r, rdtype) for r in records]
    values = sorted(set(values), key=str.lower)
    if not values:
        return {"state": "absent", "value": None, "details": f"Nessun record {rdtype} trovato."}, []
    return {"state": "present", "value": values, "details": f"{len(values)} record {rdtype} trovati."}, values


#Cerca nei record TXT soltanto i valori che iniziano con il prefisso richiesto
def filtered_txt_observation(name: str, key: str, prefix: str) -> dict[str, Any]:
   
    state, records, error = query_records(name, "TXT")
    if state == "error":
        return {"state": "error", "value": None, "details": error}
    matches = sorted(
        {text for text in (txt_text(record) for record in records)
         if text.strip().lower().startswith(prefix.lower())},
        key=str.lower,
    )
    if not matches:
        return {
            "state": "absent",
            "value": None,
            "details": f"Nessun record TXT corrispondente a {prefix} trovato.",
        }
    return {"state": "present", "value": matches, "details": f"Record {prefix} trovato."}


#Risolve i record A/AAAA e restituisce solo indirizzi IP pubblici, con eventuali avvisi.
def public_addresses(host: str) -> tuple[list[str], list[str]]:
    
    addresses: set[str] = set()
    errors: list[str] = []
    for rdtype in ("A", "AAAA"):
        state, records, error = query_records(host, rdtype)
        if state == "error" and error:
            errors.append(error)
        for record in records:
            try:
                ip = ipaddress.ip_address(format_record(record, rdtype))
                if not ip.is_global:
                    errors.append(f"{host} risolve anche verso un indirizzo non pubblico; richiesta bloccata.")
                    return [], errors
                addresses.add(str(ip))
            except ValueError:
                continue
    if not addresses and not errors:
        errors.append("Il dominio non ha record A/AAAA pubblici raggiungibili.")
    return sorted(addresses), errors

#Effettua una richiesta HTTPS limitata e raccoglie stato, header e destinazione di redirect
def fetch_https(host: str, path: str = "/") -> tuple[dict[str, Any] | None, str | None]:

    ips, errors = public_addresses(host)
    if not ips:
        return None, "; ".join(errors) or "Host non raggiungibile tramite IP pubblico."

    url = f"https://{host}{path}"
    try:
        response = requests.get(
            url,
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
            timeout=HTTP_TIMEOUT,
            allow_redirects=False,
            verify=True,
            stream=True,
        )
        try:
            raw_headers = response.raw.headers
            set_cookie_values = []
            if hasattr(raw_headers, "getlist"):
                set_cookie_values = raw_headers.getlist("Set-Cookie")
            elif response.headers.get("Set-Cookie"):
                set_cookie_values = [response.headers["Set-Cookie"]]

            selected_headers = {
                name: response.headers.get(name)
                for name in SECURITY_HEADERS
                if response.headers.get(name) is not None
            }
            result = {
                "url": url,
                "status_code": int(response.status_code),
                "headers": {k: v.strip() for k, v in selected_headers.items()},
                "set_cookie_count": len(set_cookie_values),
                "redirect_location": response.headers.get("Location"),
            }
            return result, None
        finally:
            response.close()
    except requests.exceptions.SSLError:
        return None, "Verifica TLS HTTPS non riuscita (certificato o handshake)."
    except requests.exceptions.Timeout:
        return None, "Timeout durante la richiesta HTTPS."
    except requests.exceptions.RequestException as exc:
        return None, f"Richiesta HTTPS non riuscita ({type(exc).__name__})."

#Scarica e controlla la policy MTA-STS quando il relativo record DNS è presente
def fetch_mta_sts_policy(domain: str, has_record: bool) -> dict[str, Any]:

    if not has_record:
        return {"state": "not_checked", "value": None, "details": "Record MTA-STS non presente."}

    host = f"mta-sts.{domain}"
    response_data, error = fetch_https(host, "/.well-known/mta-sts.txt")
    if error or response_data is None:
        return {"state": "error", "value": None, "details": error or "Policy non recuperabile."}

    if response_data["status_code"] != 200:
        return {
            "state": "error",
            "value": None,
            "details": f"Policy HTTPS ha restituito HTTP {response_data['status_code']} (atteso 200, senza redirect).",
        }

    try:
        #Esegue una seconda richiesta con lettura limitata per recuperare il piccolo file di policy
        resp = requests.get(
            f"https://{host}/.well-known/mta-sts.txt",
            headers={"User-Agent": USER_AGENT, "Accept": "text/plain"},
            timeout=HTTP_TIMEOUT,
            allow_redirects=False,
            verify=True,
            stream=True,
        )
        try:
            content = resp.raw.read(MAX_MTA_STS_BYTES + 1, decode_content=True)
        finally:
            resp.close()
        if len(content) > MAX_MTA_STS_BYTES:
            return {"state": "error", "value": None, "details": "Policy MTA-STS oltre il limite di dimensione previsto."}
        text = content.decode("utf-8", errors="replace")
    except requests.exceptions.RequestException as exc:
        return {"state": "error", "value": None, "details": f"Lettura policy non riuscita ({type(exc).__name__})."}

    #Analizza le direttive riconosciute e conserva separatamente le righe non valide
    parsed: dict[str, Any] = {"mx": []}
    malformed: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            malformed.append(f"Riga non riconosciuta: {line[:80]}")
            continue
        key, value = line.split(":", 1)
        key, value = key.strip().lower(), value.strip()
        if key == "mx":
            parsed["mx"].append(value.lower())
        elif key in {"version", "mode", "max_age"}:
            parsed[key] = value

    issues = list(malformed)
    if parsed.get("version") != "STSv1":
        issues.append("version deve essere STSv1.")
    if parsed.get("mode") not in {"enforce", "testing", "none"}:
        issues.append("mode deve essere enforce, testing oppure none.")
    try:
        max_age = int(parsed.get("max_age", ""))
        if max_age < 0 or max_age > 31_557_600:
            issues.append("max_age deve essere compreso tra 0 e 31557600 secondi.")
    except ValueError:
        issues.append("max_age mancante o non numerico.")
    if parsed.get("mode") in {"enforce", "testing"} and not parsed["mx"]:
        issues.append("È richiesto almeno un parametro mx.")
    parsed["mx"] = sorted(set(parsed["mx"]))
    parsed["issues"] = issues

    return {
        "state": "present" if not issues else "invalid",
        "value": parsed,
        "details": "Policy MTA-STS recuperata e analizzata." if not issues else "Policy recuperata con problemi: " + " ".join(issues),
    }


def tls_certificate(host: str) -> dict[str, Any]:
    """Verifica il certificato TLS e raccoglie scadenza, intestatario, SAN e parametri della connessione."""
    ips, errors = public_addresses(host)
    if not ips:
        return {"state": "error", "details": "; ".join(errors) or "Nessun IP pubblico."}

    last_error: str | None = None
    for ip in ips:
        try:
            context = ssl.create_default_context()
            with socket.create_connection((ip, 443), timeout=TLS_TIMEOUT) as raw_sock:
                with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    cert = tls_sock.getpeercert()
                    cert_der = tls_sock.getpeercert(binary_form=True)
                    not_after_text = cert.get("notAfter")
                    if not not_after_text:
                        raise ssl.SSLError("Il certificato non espone notAfter.")
                    expiry_epoch = ssl.cert_time_to_seconds(not_after_text)
                    expiry = datetime.fromtimestamp(expiry_epoch, tz=timezone.utc)
                    days_remaining = (expiry - datetime.now(timezone.utc)).total_seconds() / 86400
                    issuer = ", ".join(
                        f"{key}={value}"
                        for group in cert.get("issuer", [])
                        for key, value in group
                    )
                    subject = ", ".join(
                        f"{key}={value}"
                        for group in cert.get("subject", [])
                        for key, value in group
                    )
                    sans = sorted({value.lower() for kind, value in cert.get("subjectAltName", []) if kind == "DNS"})
                    cipher = tls_sock.cipher()
                    return {
                        "state": "present",
                        "verified": True,
                        "host": host,
                        "ip_used": ip,
                        "issuer": issuer,
                        "subject": subject,
                        "sans": sans,
                        "not_before": cert.get("notBefore"),
                        "not_after": expiry.isoformat(timespec="seconds"),
                        "days_remaining": round(days_remaining, 1),
                        "tls_version": tls_sock.version(),
                        "cipher": cipher[0] if cipher else None,
                        "sha256_fingerprint": hashlib.sha256(cert_der).hexdigest(),
                        "details": "Handshake TLS completato e certificato verificato dal sistema.",
                    }
        except ssl.SSLCertVerificationError as exc:
            reason = exc.verify_message or type(exc).__name__
            return {
                "state": "invalid",
                "verified": False,
                "verification_reason": reason,
                "details": f"Certificato TLS non verificato: {reason}.",
            }
        except (OSError, ssl.SSLError, ValueError) as exc:
            last_error = f"Handshake TLS non riuscito ({type(exc).__name__})."

    return {"state": "error", "verified": False, "details": last_error or "Handshake TLS non riuscito."}


def _put_observation(observations: dict[str, dict[str, Any]], key: str,
                     state: str, value: Any = None, details: str | None = None) -> None:
    """Aggiunge al dizionario delle osservazioni un controllo con stato, valore ed eventuali dettagli."""
    observations[key] = {"state": state, "value": value, "details": details}

#Trascrizione del JSON
def collect_domain(domain_raw: str, dkim_selectors: list[str] | None = None) -> dict[str, Any]:
    """Esegue una scansione esterna singola e costruisce lo snapshot di sicurezza del dominio."""
    domain = normalize_domain(domain_raw)
    selectors = [s.strip().lower() for s in (dkim_selectors or DEFAULT_DKIM_SELECTORS) if s.strip()]
    selectors = list(dict.fromkeys(selectors))[:20]
    for selector in selectors:
        if not re.fullmatch(r"[a-z0-9_-]{1,63}", selector):
            raise ScanError(f"Selettore DKIM non valido: {selector}")

    #Tutti i controlli confluiscono in observations, usato poi per il confronto con la baseline
    observations: dict[str, dict[str, Any]] = {}
    dns_data: dict[str, Any] = {}

    # Recupera i record DNS generali del dominio (indirizzi, nameserver, posta e CAA).
    for rdtype in ("A", "AAAA", "NS", "MX", "CAA"):
        obs, values = record_observation(domain, rdtype, f"dns.{rdtype}")
        observations[f"dns.{rdtype}"] = obs
        dns_data[rdtype] = values if obs["state"] == "present" else None

    #Controlla i record TXT usati per autenticazione e reportistica della posta elettronica
    mail_records = {
        "SPF": (domain, "v=spf1"),
        "DMARC": (f"_dmarc.{domain}", "v=dmarc1"),
        "MTA-STS": (f"_mta-sts.{domain}", "v=stsv1"),
        "TLS-RPT": (f"_smtp._tls.{domain}", "v=tlsrptv1"),
    }
    mail_data: dict[str, Any] = {}
    for label, (record_name, prefix) in mail_records.items():
        obs = filtered_txt_observation(record_name, f"dns.{label}", prefix)
        observations[f"dns.{label}"] = obs
        mail_data[label] = obs["value"]

    dkim_found: dict[str, list[str]] = {}
    dkim_errors: list[str] = []
    for selector in selectors:
        record_name = f"{selector}._domainkey.{domain}"
        obs = filtered_txt_observation(record_name, f"dns.DKIM.{selector}", "v=dkim1")
        if obs["state"] == "present":
            dkim_found[selector] = obs["value"]
        elif obs["state"] == "error":
            dkim_errors.append(selector)
    dkim_state = "error" if dkim_errors and not dkim_found else ("present" if dkim_found else "absent")
    observations["dns.DKIM"] = {
        "state": dkim_state,
        "value": dkim_found if dkim_found else None,
        "details": (
            f"Selettori controllati: {', '.join(selectors)}. Record trovati: {', '.join(dkim_found) or 'nessuno'}. "
            "L'assenza nei soli selettori predefiniti non dimostra che DKIM non sia configurato."
        ),
    }
    dns_data["DKIM_found_selectors"] = dkim_found
    dns_data["DKIM_selectors_checked"] = selectors

    #Recupera il file della policy MTA-STS solo se è stato trovato il relativo record DNS
    mta_obs = observations["dns.MTA-STS"]
    mta_policy = fetch_mta_sts_policy(domain, mta_obs["state"] == "present")
    observations["mta_sts.policy"] = mta_policy

    #Controlla gli header HTTP di sicurezza via HTTPS; i redirect non vengono seguiti
    http_result, http_error = fetch_https(domain, "/")
    http_data: dict[str, Any] = {"status": "error" if http_error else "ok", "error": http_error}
    if http_result:
        http_data.update(http_result)
        for header in SECURITY_HEADERS:
            value = http_result["headers"].get(header)
            _put_observation(
                observations,
                f"http.header.{header}",
                "present" if value else "absent",
                value,
                "Header presente." if value else "Header non rilevato nella risposta HTTPS iniziale.",
            )
        http_data["headers"] = http_result["headers"]
    else:
        for header in SECURITY_HEADERS:
            _put_observation(observations, f"http.header.{header}", "error", None, http_error)

    # Verifica il certificato TLS tramite il modulo ssl, inclusi catena e nome host
    tls_data = tls_certificate(domain)
    if tls_data.get("state") == "present":
        _put_observation(observations, "tls.verification", "present", "verified", tls_data.get("details"))
        for key in ("issuer", "subject", "sans", "tls_version", "cipher", "sha256_fingerprint", "not_after"):
            _put_observation(observations, f"tls.{key}", "present", tls_data.get(key), tls_data.get("details"))
    elif tls_data.get("state") == "invalid":
        _put_observation(observations, "tls.verification", "invalid", "unverified", tls_data.get("details"))
        for key in ("issuer", "subject", "sans", "tls_version", "cipher", "sha256_fingerprint", "not_after"):
            _put_observation(observations, f"tls.{key}", "error", None, tls_data.get("details"))
    else:
        _put_observation(observations, "tls.verification", "error", None, tls_data.get("details"))
        for key in ("issuer", "subject", "sans", "tls_version", "cipher", "sha256_fingerprint", "not_after"):
            _put_observation(observations, f"tls.{key}", "error", None, tls_data.get("details"))

    return {
        "domain": domain,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dns": dns_data,
        "email": mail_data,
        "mta_sts_policy": mta_policy,
        "http": http_data,
        "tls": tls_data,
        "observations": observations,
    }

#Regole indicative di priorità per le variazioni: supportano la revisione, ma non costituiscono una valutazione formale del rischio
HIGHER_RISK_REMOVALS = {
    "http.header.content-security-policy": "high",
    "http.header.strict-transport-security": "high",
    "dns.MTA-STS": "high",
}
MEDIUM_RISK_REMOVALS = {
    "http.header.x-content-type-options": "medium",
    "http.header.x-frame-options": "medium",
    "dns.DMARC": "medium",
    "dns.CAA": "medium",
    "dns.SPF": "medium",
    "dns.TLS-RPT": "low",
    "http.header.referrer-policy": "low",
    "http.header.permissions-policy": "low",
}

#Confronta baseline e scansione attuale, considerando solo i controlli effettivamente verificabili
#Restituisce le variazioni e le chiavi confrontabili.
def compare_snapshots(baseline: dict[str, Any], current: dict[str, Any]) -> tuple[list[dict[str, Any]], set[str]]:
    old_obs = baseline.get("observations", {})
    new_obs = current.get("observations", {})
    changes: list[dict[str, Any]] = []
    comparable: set[str] = set()

    # Valuta l'unione delle chiavi per individuare anche controlli comparsi o scomparsi.
    for key in sorted(set(old_obs) | set(new_obs)):
        old = old_obs.get(key, {"state": "absent", "value": None})
        new = new_obs.get(key, {"state": "error", "value": None})
        if new.get("state") in {"error", "not_checked"}:
            continue
        if old.get("state") in {"error", "not_checked"}:
            continue
        comparable.add(key)

        old_state, new_state = old.get("state"), new.get("state")
        old_value, new_value = old.get("value"), new.get("value")
        if old_state == new_state and old_value == new_value:
            continue

        if key == "tls.verification" and new_state == "invalid":
            severity = "high"
        elif key == "mta_sts.policy" and new_state == "invalid":
            severity = "high"
        elif old_state == "present" and new_state == "absent":
            severity = HIGHER_RISK_REMOVALS.get(key, MEDIUM_RISK_REMOVALS.get(key, "medium"))
        elif key == "tls.sha256_fingerprint" or key == "tls.not_after":
            severity = "info"  #Il rinnovo del certificato è spesso un cambiamento ordinario
        elif key.startswith("dns.A") or key.startswith("dns.AAAA") or key == "dns.NS" or key == "dns.MX":
            severity = "info"  #Le modifiche agli IP o all'instradamento della posta possono essere legittime
        else:
            severity = "medium"

        #Un indebolimento della policy DMARC viene segnalato con priorità maggiore
        if key == "dns.DMARC" and old_state == "present" and new_state == "present":
            old_text = " ".join(old_value or []).lower()
            new_text = " ".join(new_value or []).lower()
            old_policy = re.search(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)", old_text)
            new_policy = re.search(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)", new_text)
            order = {"none": 0, "quarantine": 1, "reject": 2}
            if old_policy and new_policy and order[new_policy.group(1)] < order[old_policy.group(1)]:
                severity = "high"

        #Il passaggio di MTA-STS da enforce a testing/none rappresenta un possibile indebolimento
        if key == "mta_sts.policy" and old_state == "present" and new_state == "present":
            old_mode = (old_value or {}).get("mode")
            new_mode = (new_value or {}).get("mode")
            if old_mode == "enforce" and new_mode in {"testing", "none"}:
                severity = "high"

        changes.append({
            "field_key": key,
            "old_value": old_value,
            "new_value": new_value,
            "old_state": old_state,
            "new_state": new_state,
            "severity": severity,
        })

    return changes, comparable