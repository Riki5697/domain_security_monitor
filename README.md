# Domain Security Monitor

Prototipo Python per **Security Baseline & Drift Detection** di un dominio pubblico autorizzato.

L'applicazione esegue verifiche esterne e salva i risultati in SQLite:

- **DNS/email:** A, AAAA, NS, MX, CAA, SPF, DMARC, MTA-STS, TLS-RPT e ricerca DKIM su una lista configurabile di selettori.
- **MTA-STS:** presenza del record DNS e recupero/controllo della policy HTTPS.
- **HTTP/HTTPS:** risposta HTTPS iniziale e header `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` e `Permissions-Policy`.
- **TLS:** handshake verificato con il modulo standard `ssl`, versione TLS, cipher, dati del certificato e giorni alla scadenza.
- **Baseline:** approvazione di una scansione come configurazione di riferimento, con versioni precedenti conservate.
- **Drift Detection:** confronto delle scansioni con la baseline attiva, registro delle variazioni e gestione del loro stato.
- **Storico:** scansioni archiviate nel database SQLite e scaricabili in JSON/CSV.

## 1. Requisiti

- Python **3.11 o superiore**.
- Connessione Internet.
- Un dominio pubblico sul quale si è autorizzati a eseguire verifiche esterne.

Il progetto è stato scritto per essere eseguito localmente su Windows, macOS o Linux.

## 2. Installazione su Windows

Apri PowerShell e spostati nella cartella del progetto. Per esempio, se la cartella è in Download:

```powershell
cd "$HOME\Downloads\domain_security_monitor"
```

Crea un ambiente virtuale:

```powershell
py -3 -m venv .venv
```

Attivalo:

```powershell
.venv\Scripts\Activate.ps1
```

Se PowerShell impedisce l'attivazione dello script, puoi usare il Prompt dei comandi (`cmd.exe`) e lanciare:

```bat
.venv\Scripts\activate.bat
```

Aggiorna pip e installa i pacchetti:

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## 3. Installazione su macOS o Linux

Apri il Terminale e raggiungi la cartella del progetto:

```bash
cd ~/Downloads/domain_security_monitor
```

Crea e attiva l'ambiente virtuale:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Installa le dipendenze:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## 4. Avvio della dashboard

Con l'ambiente virtuale attivo, esegui:

```bash
python -m streamlit run app.py
```

Streamlit avvierà il server locale e mostrerà un indirizzo, normalmente:

```text
http://localhost:8501
```

Apri quell'indirizzo nel browser. Per fermare l'applicazione torna al terminale e premi `Ctrl+C`.

## 5. Come usare il programma

1. Nella barra laterale inserisci un dominio, ad esempio `example.com` (usa un dominio che sei autorizzato a verificare).
2. Controlla i selettori DKIM. I valori predefiniti (`selector1`, `selector2`, `default`, `google`, `mail`) sono soltanto esempi comuni: per una verifica DKIM significativa inserisci i selettori effettivamente utilizzati dal dominio.
3. Apri **Nuova scansione** e premi **Avvia scansione**.
4. Esamina i risultati. Un controllo `assente` non sempre indica una vulnerabilità: valuta il contesto e la necessità del servizio.
5. Quando hai verificato che la configurazione rappresenti lo stato desiderato, vai in **Baseline** e approva la scansione.
6. Esegui una nuova scansione in un momento successivo. Il programma confronterà le osservazioni confrontabili con la baseline attiva.
7. In **Drift Detection** consulta le modifiche, filtra gli eventi e aggiorna il loro stato dopo la revisione.
8. In **Risultati e storico** visualizza le scansioni precedenti ed esporta i risultati.

### Eseguire una scansione da terminale

Per una scansione singola, con l'ambiente virtuale attivo:

```bash
python scan_once.py example.com
```

Per specificare i selettori DKIM:

```bash
python scan_once.py example.com --dkim-selectors selector1,selector2,google
```

Questo comando usa lo stesso database SQLite della dashboard. Se esiste una baseline attiva, confronta automaticamente la scansione con essa e registra gli eventi di drift.

### Pianificare scansioni ricorrenti

La dashboard Streamlit non resta in esecuzione in background quando viene chiusa. Per scansioni automatiche puoi pianificare `scan_once.py` con lo strumento del sistema operativo:

- **Windows:** apri Utilità di pianificazione, crea un'attività con trigger giornaliero; come programma indica il percorso a `.venv\Scripts\python.exe`; come argomenti indica il percorso completo di `scan_once.py` seguito dal dominio, ad esempio `"C:\...\domain_security_monitor\scan_once.py" example.com`; imposta la cartella del progetto come directory di avvio.
- **macOS/Linux:** usa `cron` per richiamare il Python dell'ambiente virtuale e `scan_once.py`. Esempio giornaliero alle 08:00 (sostituisci i percorsi e il dominio):

```cron
0 8 * * * /percorso/domain_security_monitor/.venv/bin/python /percorso/domain_security_monitor/scan_once.py example.com >> /percorso/domain_security_monitor/scan.log 2>&1
```

Pianifica scansioni soltanto per domini che sei autorizzato a verificare; per un progetto di tirocinio concorda frequenza e perimetro con il referente aziendale.

### Stati degli eventi di drift

- `open`: variazione rilevata e non ancora esaminata.
- `reviewed`: variazione esaminata.
- `accepted`: variazione riconosciuta come autorizzata; non aggiorna la baseline.
- `resolved`: la scansione successiva ha rilevato che il campo è tornato al valore di baseline.
- `superseded`: la stessa voce ha subito una variazione ulteriore rispetto all'evento precedente.

Per aggiornare la baseline dopo una modifica autorizzata, approva una nuova scansione dalla scheda **Baseline**. Non basta impostare un evento su `accepted`.

## 6. Dove vengono salvati i dati

Il database viene creato automaticamente al primo avvio in:

```text
data/domain_security_monitor.sqlite3
```

Per conservare lo storico, fai una copia di backup di questo file quando l'applicazione è ferma.

## 7. Limiti importanti del prototipo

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

## 8. Struttura dei file

```text
domain_security_monitor/
├── app.py               # Dashboard Streamlit
├── scanner.py           # Raccolta DNS, HTTP, MTA-STS e TLS
├── storage.py           # Database SQLite e storico
├── scan_once.py         # Scansione da terminale / pianificatore OS
├── requirements.txt     # Pacchetti Python
├── README.md            # Istruzioni
├── .gitignore
└── data/                # Database creato all'avvio
```

## 9. Verifica rapida dell'installazione

Dopo l'installazione, puoi controllare le versioni con:

```bash
python --version
python -m pip show streamlit requests dnspython pandas
```

Se il comando `streamlit` non viene riconosciuto, usa sempre la forma:

```bash
python -m streamlit run app.py
```
