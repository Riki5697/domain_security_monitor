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

Puoi controllare tutte le informazioni riguardo il dominio selezionato, e notare anche se manca il certificato TLS.
In basso, si puo' anche scaricare il file JSON del record DNS.

Da qui puoi passare a diverse opzioni:
- **Risultato e Storico**
- **Baseline**
- **Drift Detection**

## Risultato e Storico
Qui puoi vedere il numero di scansioni fatte su questo dominio, e se vi sono state delle variazioni. 
<img width="1413" height="422" alt="image" src="https://github.com/user-attachments/assets/49c6f2d7-cddc-46bf-a3a1-2f4084fb7402" />

## Baseline
Qui puoi vedere la Baseline attualmente attiva: <br>
<img width="1367" height="497" alt="image" src="https://github.com/user-attachments/assets/68ec4eef-f475-439a-9187-fb611f9fc9ef" /><br>
Con il menu a tendina scegliere una delle vecchie scansioni e selezionarle come Baseline attuale:<br>
<img width="1341" height="392" alt="image" src="https://github.com/user-attachments/assets/6e67cd9a-5e96-4a81-82cb-01656c81ceb9" /><br>

Puoi attivare una vecchia baseline ed eseguire una nuova scansione per effettivamente notare delle variazioni. 

## Drift Detection
Qui puoi notare la modifica effettuata:<br>
<img width="1367" height="548" alt="image" src="https://github.com/user-attachments/assets/70ae01ce-15a4-444b-90c9-86c571d0ff39" /><br>
Puoi anche scaricare in formato CSV le informazioni sul Drift.

Puoi anche modificare lo stato della *Drift Detection*:
### Stati degli eventi di drift
- `open`: variazione rilevata e non ancora esaminata.
- `reviewed`: variazione esaminata.
- `accepted` indica una variazione riconosciuta come autorizzata, ma non aggiorna la Baseline.
- `resolved`: la scansione successiva ha rilevato che il campo è tornato al valore di Baseline.
