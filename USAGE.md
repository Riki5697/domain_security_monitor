# Come Usarlo
Una volta avviato sul terminale, vedremo questo:
<img width="998" height="116" alt="image" src="https://github.com/user-attachments/assets/32cb97c2-16f1-4c14-8cf9-0b54ecc556fa" />
<br>

E si aprira' la seguente pagina:
<img width="1896" height="891" alt="image" src="https://github.com/user-attachments/assets/f964cf47-25a9-4783-b86f-94f30c709bcb" /><br>

Per fermare l'esecuzione, torna sul terminale e premi `Ctrl+C`.

Nella barra laterale puoi inserire un dominio, come `example.com`:<br>
<img width="393" height="340" alt="image" src="https://github.com/user-attachments/assets/78559dd5-c8e6-497f-85a3-cca737c482c5" /><br>
Inserire i selettori DKIM voluti, di default sono inseriti quelli in foto. 
Puoi anche impostare quando il programma puo' segnalare la scadenza del certificato TLS.

> ***Importante***:
> (usa un dominio che sei autorizzato a verificare)

Dopo aver inserito le informazioni dalla barra laterale, vai su **Nuova scansione** e Premi **Avvia scansione**:<br>
<img width="1393" height="842" alt="image" src="https://github.com/user-attachments/assets/ba68e8d4-852e-4a3f-ba7a-5f0760ef8859" />

Potremmo controllare tutte le informazioni riguardo il dominio selezionato, e notare anche se manca il certificato TLS.
In basso, si puo' anche scaricare il file JSON del record DNS.

Passiamo a **Risultati e Storico**:<br>
<img width="1413" height="422" alt="image" src="https://github.com/user-attachments/assets/49c6f2d7-cddc-46bf-a3a1-2f4084fb7402" />

Qui possiamo vedere il numero di scansioni fatte su questo dominio, e se vi sono state delle variazioni.


Esamina i risultati. Un controllo `assente` non sempre indica una vulnerabilità: valuta il contesto e la necessità del servizio.
Quando hai verificato che la configurazione rappresenti lo stato desiderato, vai in **Baseline** e approva la scansione.
Esegui una nuova scansione in un momento successivo. Il programma confronterà le osservazioni confrontabili con la baseline attiva.
In **Drift Detection** consulta le modifiche, filtra gli eventi e aggiorna il loro stato dopo la revisione.
In **Risultati e storico** visualizza le scansioni precedenti ed esporta i risultati.

### Stati degli eventi di drift
- `open`: variazione rilevata e non ancora esaminata.
- `reviewed`: variazione esaminata.
- `accepted`: variazione riconosciuta come autorizzata; non aggiorna la baseline.
- `resolved`: la scansione successiva ha rilevato che il campo è tornato al valore di baseline.
- `superseded`: la stessa voce ha subito una variazione ulteriore rispetto all'evento precedente.
