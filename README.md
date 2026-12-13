# Domain Security Monitor
Programma Python per **Security Baseline & Drift Detection** di un dominio pubblico autorizzato.

L'applicazione esegue verifiche esterne e salva i risultati in un Database SQLite:
- ***DNS/email:*** A, AAAA, NS, MX, CAA, SPF, DMARC, MTA-STS, TLS-RPT e ricerca DKIM su una lista configurabile di selettori.
- ***MTA-STS:*** presenza del record DNS e recupero/controllo della policy HTTPS.
- ***HTTP/HTTPS:*** risposta HTTPS iniziale e header `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` e `Permissions-Policy`.
- ***TLS:*** handshake verificato con il modulo standard `ssl`, versione TLS, cipher, dati del certificato e giorni alla scadenza.
- ***Baseline:*** approvazione di una scansione come configurazione di riferimento, con versioni precedenti conservate.
- ***Drift Detection:*** confronto delle scansioni con la baseline attiva, registro delle variazioni e gestione del loro stato.
- ***Storico:*** scansioni archiviate nel database SQLite e scaricabili in JSON/CSV.

## Come scaricarlo
Usare questo comando per scaricare la repository:
```
git clone https://github.com/Riki5697/domain_security_monitor
```

## Come usarlo
### Requisiti
- Python **3.11 o superiore**.
- Connessione ad Internet.
- Un dominio pubblico sul quale si è autorizzati a eseguire delle verifiche esterne.
- `streamlit`: Framework python per costruire un'interfaccia web senza usare HTML.
- `requests`: Libreria per mandare delle richieste sui security header agli endpoint HTTP/HTTPS.
- `dnspython`: Libreria per interrogare le query DNS per conoscere i record DKIM, SPF, MTA-STS, TLS-RPT.
- `pandas`: Libreria per organizzare i dati.

### Avvio della dashboard
Una volta dentro la cartella, esegui:
```
python -m streamlit run app.py
```
Streamlit avvierà il server locale e poi accedi dal browser a questo indirizzo:
```
http://localhost:8501
```

Se invece volessi avviarlo su un'altra porta, puoi scrivere:
```
python -m streamlit run app.py --server.port [porta desiderata]
```
***Important*** <br>
Guarda [Usage.md](https://github.com/Riki5697/domain_security_monitor/edit/main/USAGE.md)

## Database
Il database viene creato automaticamente al primo avvio in:
```
data/domain_security_monitor.sqlite3
```
Per altre info Guarda [Database.md](https://github.com/Riki5697/domain_security_monitor/edit/main/DATABASE.md)

## Struttura dei file
- `app.py`: File principale che crea l'interfaccia e avvia il server.
- `scanner.py`: Libreria per effettuare i controlli sul dominio.
- `storage.py`: Libreria per gestire il database SQLite.
- `test`: si possono aggiungere domini di esempio, guardare `test_core.py` per altre info.
