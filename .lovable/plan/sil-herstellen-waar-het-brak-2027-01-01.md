# SIL herstellen waar het brak

Op 1 januari 2027 heb ik SIL gericht proberen te breken in de testversie. Dezelfde code staat live. De live site hield mijn testprogramma tegen; die heb ik daarom niet op misbruik getest.

## Wat stukging, ergste eerst

1. **SIL zegt "Nothing found" terwijl de bronnen onleesbare antwoorden gaven.** Ik liet elke bron onzin terugsturen bij Log4j. Uitkomst: "No sources were found for this query." Dat is voor SIL de gevaarlijkste fout: een storing lijkt op afwezigheid.
2. **Zoeken kan stil over iets anders gaan.**
   - Een CVE-nummer met lange of speciale streepjes, zoals bij kopiëren uit een document, geeft "Nothing found" in plaats van Log4j.
   - "7-zip" zoekt op "zip", "3CX" op "cx", "1Password" op "password".
   - "Битрикс" zoekt nergens op en toont recente wijzigingen, met bovenaan HAProxy.
3. **Een rapportbestand openen laat je eigen nieuws verdwijnen.** Na het openen van een nieuwsrapport waren "Latest news" op Nuggets en het nieuws op de homepage weg.
4. **Na een mislukte start herstelt de motor niet.** Viel de verbinding weg bij het laden, dan bleef elke nieuwe poging in Nuggets mislukken, ook toen de verbinding terug was. De tekst zegt ten onrechte "on our side".
5. **Herladen tijdens een onderzoek blokkeert SIL 91 seconden.** Het scherm zegt dat SIL zoekt, maar er draait niets en "Hold to stop" doet niets.
6. **Het gedeelde nieuws op de homepage valt geregeld weg.** Het staat op vier keer per dag, maar GitHub sloeg beurten over. Er zat tot bijna 14 uur tussen, terwijl nieuws na 12 uur verdwijnt. Vanochtend was het laatste nieuws 13 uur oud.
7. **Sommige links geven een foutpagina.** Bijvoorbeeld `/trace?q=2021`. "Try again" helpt niet.
8. **Signal Trace opent niet als de browser opslag blokkeert.** De andere zes geteste pagina's openen dan wel.
9. **Een niet-bestaand CVE-nummer krijgt "Sources were found, but nothing that can be compared".** Dat wekt de indruk dat het nummer bestaat.
10. **Agent Trace noemt stappen "missing" als het de datums niet kan lezen**, zoals `31/12/2026 10:00` of een getal als tijd.

## Wat overeind bleef

- 40.000 willekeurige zoekteksten: geen crash.
- Verboden adressen en privégegevens via de doorgeefpunten: geweigerd of beperkt tot openbare gegevens.
- Schadelijke code in een log: niet uitgevoerd. Een vervalst nieuwsbericht verscheen niet als eigen nieuws.
- Beschadigde opgeslagen gegevens: alle vijf geteste pagina's openden.
- Uitgevallen of begrenzende bronnen: eerlijk gemeld.
- Negen pagina's op 320, 393 en 1280 breed: niets liep buiten beeld. De automatische toegankelijkheidscontrole op telefoonformaat vond geen fouten.

## Wat ik ga doen

### Stap 1: nooit een storing als afwezigheid tonen
- Onleesbare antwoorden tellen als bronfout. De uitkomst wordt "Sources unreachable" of "Completed with warnings", met de naam van de bron.
- Bij een CVE-nummer dat geen enkele leesbare bron kent, staat er dat geen gecontroleerde bron een record gaf. Niet dat het nummer niet bestaat.

### Stap 2: zoeken wat iemand typt
- Alle gangbare streepjes, brede tekens en `CVE202144228` worden een gewoon CVE-nummer.
- Productnamen die met een cijfer beginnen blijven heel.
- Kan SIL geen zoekwoord herkennen, dan start er niets en vraagt het om een productnaam in Latijnse letters of een CVE-nummer. Bewuste vragen zoals "recent changes" blijven werken.

### Stap 3: onderzoeken die zichzelf herstellen
- Een mislukte start ruimt de motor op, zodat de volgende poging opnieuw laadt. De melding noemt de verbinding.
- Na herladen is het afgebroken onderzoek meteen herkenbaar en kun je direct opnieuw beginnen. Een onderzoek in een ander tabblad blijft ongemoeid.

### Stap 4: bestanden gescheiden van eigen onderzoek
- Geopende rapporten blijven leesbaar onder Saved results, met een zichtbaar label. Ze tellen niet mee voor Latest news, de homepage, automatisch zoeken, "eerder gezien" of de export van eigen controles.

### Stap 5: nieuws, links en opslag
- Het gedeelde nieuws krijgt elke twee uur een kans. De grens van 12 uur blijft.
- Verkeerde waarden in een link worden genegeerd of als tekst gelezen.
- Zonder opslag opent Signal Trace gewoon, met de melding dat resultaten niet bewaard kunnen worden.

### Stap 6: logs met andere datums
- Agent Trace leest ook tijden als getal. Bij een datum die twee dingen kan betekenen gokt het niet.
- Zijn alle tijden onleesbaar, dan is dat de hoofdmelding, met een voorbeeld dat wel werkt.

### Stap 7: dezelfde aanval opnieuw
- Ik herhaal alle tien mislukte proeven en daarna de volledige testreeksen.
- Elke herstelde regel krijgt een blijvende test.
- Publiceren doe ik pas na jouw akkoord.

## Technische details

- **1:** `public.py` (`outcome`) telt een HTTP 200 als `ok`, ook als de inhoud niet te verwerken is. Eerst per bron vastleggen waar de verwerking stopt, dan de status doorgeven via `pipeline.py`. Producer, `validate.py` en `sil.schema.ts` blijven gelijk; de engine zelf wijzigt niet.
- **2:** `canonical` en de woordherkenning in `interpret.py`, gespiegeld in `findIdentifiers` (`sil.format.ts`). `scopeQuery` moet heen en terug dezelfde vraag geven.
- **3:** de `run`-tak in `engine.worker.ts` zet een afgewezen `engine` niet terug op `null`. Herstel moet ook een mislukte module-import vernieuwen, dus de worker zelf vervangen.
- **5:** `settle` in `sil.engine.ts` wacht 90 seconden. Een Web Lock per onderzoek toont of een ander tabblad het nog uitvoert; zonder Web Locks blijft de huidige wachttijd.
- **4:** `lastNews` kiest ook geïmporteerde runs, waarna `useResult` ze afwijst omdat `run_id` verschilt. `RunStatus` krijgt een lokaal kenmerk `imported`; ook `newsHistory`, `goldHistory` en `AutoNews` gebruiken het.
- **6:** `.github/workflows/news.yml`, plus teksten die "every six hours" noemen.
- **7:** `validateSearch` in `trace`, `index`, `result.$id` en `archive`.
- **8:** `supported()` leest `indexedDB` zonder foutopvang.
- **10:** `_time` en de samenvatting in `agent_trace.py`.
- `rules.ts` en `changes.ts` worden bijgewerkt waar een zichtbare regel verandert.

## Niet getest

Een echte iPhone, misbruik van de live site, veel bezoekers tegelijk en een volle opslag.

## Later mogelijk

- Andere schriften echt doorzoekbaar maken, zoals Cyrillisch en Chinees.
- Nederlandse vragen begrijpen. "Welke lekken zijn er in WordPress?" zoekt nu op "welke", "lekken" en "zijn".
