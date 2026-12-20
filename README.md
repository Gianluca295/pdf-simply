<h1 align="center">PDF Simply</h1>

<p align="center">
  <b>Un programma gratuito per lavorare con i PDF, con la firma digitale italiana.</b><br>
  Leggere, modificare, firmare e verificare i documenti, tutto sul proprio computer.
</p>

PDF Simply è una versione di [PdfCraft](https://github.com/storytold/pdfcraft) con le funzioni che
servono in Italia. PdfCraft è stato creato dal team ArtCraft e dai suoi contributori: quasi tutto
il programma è loro, con la stessa licenza libera (MIT oppure Apache-2.0). PDF Simply non è un
prodotto ArtCraft e non ne usa nome e logo.

## Scaricare il programma

👉 **[Vai alla pagina dei download](https://github.com/Gianluca295/pdf-simply/releases/latest)**

- **PDF-Simply-32bit.zip**: consigliato. Funziona anche con le chiavette che portano solo il
  software a 32 bit (per esempio InfoCamere con Firma4ng).
- **PDF-Simply-64bit.zip**: per chi ha installato il software a 64 bit della chiavetta (per
  esempio InfoCamere Sign Desktop).

Come si usa:

1. Scarica lo zip, fai clic destro e scegli **Estrai tutto**.
2. Fai doppio clic sul programma: non c'è niente da installare.
3. Se Windows mostra l'avviso blu "PC protetto", clicca **Ulteriori informazioni** e poi
   **Esegui comunque** (il programma non ha ancora la firma di un editore).

> È una **versione di prova**, senza garanzie: è stata provata su pochi computer e con poche
> chiavette. Per i documenti importanti controlla sempre il risultato.

## Cosa fa in più rispetto a PdfCraft

- **Firma digitale `.p7m` (CAdES)** con la chiavetta o la smart card (Aruba, InfoCamere e altre):
  Menu → File → "Firma in un file .p7m".
- **Apertura e verifica dei file `.p7m`**: chi ha firmato, se il documento è integro, se il
  certificato è qualificato, scaduto o revocato.
- **Verifica online**, solo quando si preme il pulsante: chiede al certificatore se il certificato
  è revocato o sospeso e controlla l'elenco AgID dei certificatori qualificati. Il documento non
  viene mai inviato a nessuno. È l'unica eccezione alla regola di PdfCraft "nessuna connessione".
- **Modifica del testo migliorata**: i paragrafi si ridistribuiscono fino al margine e restano
  giustificati, il testo sotto scende, il salvataggio tiene sempre quello che si sta scrivendo.

L'elenco completo, con i limiti conosciuti, è nel [promemoria delle novità](NOVITA-PDF-SIMPLY.md).

## Tutto il resto

Per tutte le altre funzioni (pagine, commenti, moduli, OCR, protezione, confronto, esportazione) e
per le informazioni tecniche vale la documentazione di PdfCraft:
[README originale di PdfCraft](README-PdfCraft.md) (in inglese).

## Licenza e riconoscimenti

PDF Simply è distribuito con la stessa licenza di PdfCraft: MIT oppure Apache-2.0, a scelta
(file `LICENSE-MIT` e `LICENSE-APACHE`). Grazie al team ArtCraft e a tutti i contributori di
PdfCraft per aver reso libero il loro lavoro.
