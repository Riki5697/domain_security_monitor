# Domain Security Monitor
Prototipo Python per **Security Baseline & Drift Detection** di un dominio pubblico autorizzato.

L'applicazione esegue verifiche esterne e salva i risultati in un Database SQLite:

- **DNS/email:** A, AAAA, NS, MX, CAA, SPF, DMARC, MTA-STS, TLS-RPT e ricerca DKIM su una lista configurabile di selettori.
- **MTA-STS:** presenza del record DNS e recupero/controllo della policy HTTPS.
- **HTTP/HTTPS:** risposta HTTPS iniziale e header `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` e `Permissions-Policy`.
- **TLS:** handshake verificato con il modulo standard `ssl`, versione TLS, cipher, dati del certificato e giorni alla scadenza.
- **Baseline:** approvazione di una scansione come configurazione di riferimento, con versioni precedenti conservate.
- **Drift Detection:** confronto delle scansioni con la baseline attiva, registro delle variazioni e gestione del loro stato.
- **Storico:** scansioni archiviate nel database SQLite e scaricabili in JSON/CSV.

Il progetto è stato scritto per essere eseguito localmente su Windows, macOS o Linux.

## Come scaricarlo
```
git clone https://github.com/Riki5697/domain_security_monitor
```

## Come usarlo
### Requisiti
- Python **3.11 o superiore**.
- Connessione Internet.
- Un dominio pubblico sul quale si è autorizzati a eseguire verifiche esterne.
- Librerie varie da scaricare

### Avvio della dashboard
Con l'ambiente virtuale attivo, esegui:
```
python -m streamlit run app.py
```

Streamlit avvierà il server locale e poi accedi dal browser a questo indirizzo:
```
http://localhost:8501
```

### Stati degli eventi di drift

- `open`: variazione rilevata e non ancora esaminata.
- `reviewed`: variazione esaminata.
- `accepted`: variazione riconosciuta come autorizzata; non aggiorna la baseline.
- `resolved`: la scansione successiva ha rilevato che il campo è tornato al valore di baseline.
- `superseded`: la stessa voce ha subito una variazione ulteriore rispetto all'evento precedente.

Per aggiornare la baseline dopo una modifica autorizzata, approva una nuova scansione dalla scheda **Baseline**. Non basta impostare un evento su `accepted`.

## Database
Il database viene creato automaticamente al primo avvio in:
```
data/domain_security_monitor.sqlite3
```

Per conservare lo storico, fai una copia di backup di questo file quando l'applicazione è ferma.

## Limiti importanti del prototipo

- **Solo verifiche esterne:** non accede ad Azure, Microsoft 365, endpoint, log, dispositivi o rete interna.
- **Pianificazione:** la scansione dalla dashboard è manuale. Per eseguire controlli periodici anche quando Streamlit è chiuso, il progetto include `scan_once.py`, che può essere richiamato da Utilità di pianificazione di Windows o `cron`.
- **DKIM:** il dominio può usare selettori non inclusi nella lista. L'assenza di un record nei selettori provati non dimostra l'assenza di DKIM.
- **DNSSEC:** questa versione non esegue una validazione DNSSEC completa.
- **CAA:** controlla il record CAA pubblicato direttamente sul nome inserito; non risolve l'ereditarietà dai domini genitori.
- **MTA-STS/TLS-RPT:** la presenza di record e policy non dimostra che i report siano effettivamente ricevuti o che tutti i server mittenti rispettino le policy.
- **HTTP:** non segue i redirect; gli header analizzati appartengono alla risposta HTTPS iniziale del dominio inserito.
- **TLS:** un errore di verifica viene mostrato come non verificabile/errore; i dettagli di scadenza sono disponibili quando il certificato consente un handshake verificato.
- **Drift:** un cambiamento è una differenza dalla baseline, non la prova di un attacco. Alcune variazioni (IP, certificati rinnovati, header dinamici) possono essere legittime.
- **Priorità:** le etichette `high`, `medium`, `low` e `info` sono indicazioni preliminari del prototipo, non una valutazione formale del rischio ISO/IEC 27001.

Esegui soltanto richieste a basso impatto su domini pubblici autorizzati. Non usare il programma per testare domini di terzi senza permesso.

## Struttura dei file
app.py               # Dashboard Streamlit
scanner.py           # Raccolta DNS, HTTP, MTA-STS e TLS
storage.py           # Database SQLite e storico



