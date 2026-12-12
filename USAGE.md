# Come Usarlo
(foto)<br>
Per fermare l'applicazione torna al terminale e premi `Ctrl+C`.

Nella barra laterale inserisci un dominio, ad esempio `example.com` (usa un dominio che sei autorizzato a verificare).
Controlla i selettori DKIM. I valori predefiniti (`selector1`, `selector2`, `default`, `google`, `mail`) sono soltanto esempi comuni: per una verifica DKIM significativa inserisci i selettori effettivamente utilizzati dal dominio.
Apri **Nuova scansione** e premi **Avvia scansione**.
Esamina i risultati. Un controllo `assente` non sempre indica una vulnerabilità: valuta il contesto e la necessità del servizio.
Quando hai verificato che la configurazione rappresenti lo stato desiderato, vai in **Baseline** e approva la scansione.
Esegui una nuova scansione in un momento successivo. Il programma confronterà le osservazioni confrontabili con la baseline attiva.
In **Drift Detection** consulta le modifiche, filtra gli eventi e aggiorna il loro stato dopo la revisione.
In **Risultati e storico** visualizza le scansioni precedenti ed esporta i risultati.
