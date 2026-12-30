# PDF Simply: promemoria delle novità

PDF Simply è una versione di [PdfCraft](https://github.com/storytold/pdfcraft) (team ArtCraft e
contributori, licenza MIT OR Apache-2.0) con le funzioni che servono in Italia. Questo promemoria
riassume cosa è stato aggiunto o corretto rispetto a PdfCraft.

## Firma digitale italiana

- **Firma `.p7m` (CAdES)** con la chiavetta o la smart card: Menu → File → "Firma in un file .p7m".
  Il PIN sbagliato viene contato e il programma avvisa quando restano pochi tentativi.
- **Apertura e verifica dei `.p7m`**: una barra dice chi ha firmato, se il documento è integro, se
  il certificato è qualificato, il ruolo indicato (per esempio "Notaio") e le date di validità.
- **Verifica online** (solo quando si preme il pulsante): chiede al certificatore se il certificato
  è revocato o sospeso e controlla l'elenco AgID dei certificatori qualificati. Il documento non
  viene mai inviato.
- **Certificati scaduti o revocati**: la barra diventa rossa ("Firma NON valida"); un certificato
  scaduto non si può usare per firmare.
- I certificati non adatti alla firma (per esempio "localhost") non si possono scegliere.
- Se la chiavetta non viene trovata: pulsante "Scegli il file della chiavetta…" e messaggi chiari.
  Esiste anche la versione a 32 bit, per le chiavette che portano solo il software a 32 bit.

## Modifica del testo

- "Modifica testo e immagini" è anche in Menu → Modifica.
- **Salva** tiene anche il testo del riquadro ancora aperto.
- Il testo in modifica resta sulle sue righe e dentro la pagina, anche ingrandita.
- I paragrafi **si ridistribuiscono fino al margine** e restano giustificati; le parole nuove
  prendono il carattere della parola prima; grassetto e corsivo si mantengono.
- Se un paragrafo si allunga, **quello che sta sotto scende**; se il testo esce dalla pagina
  compare un avviso rosso.
- L'Invio va a capo con la distanza normale; una riga vuota non spezza il testo in più blocchi.
- Il testo aggiunto si modifica con un solo clic; i riquadri compaiono solo sotto il mouse.

## Altre comodità

- Pulsante × per chiudere il documento; i documenti si aprono al 100%.
- Se una stampante rifiuta il lavoro (succede con alcuni driver, per esempio Brother MFC-J6945DW),
  una finestra propone di aprire il documento pronto per la stampa con il programma predefinito.
- Nome, icona e collegamenti di PDF Simply; riconoscimento a PdfCraft nelle informazioni.

## Limiti conosciuti

- Il testo in più non passa da solo alla pagina successiva (come in Adobe Acrobat).
- PDF/A: funziona solo se il PDF contiene già i suoi caratteri.
- Il servizio OCSP di InfoCamere dà una risposta non accettata: il controllo usa l'elenco dei
  certificati revocati (il risultato è comunque corretto).
- Da Word a PDF: non c'è ancora; si usa "Salva con nome → PDF" di Word.
