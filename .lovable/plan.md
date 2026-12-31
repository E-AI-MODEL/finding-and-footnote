# De terechte kritiek uit de review oplossen

## Wat de twee bestanden laten zien

| Kritiek | Oordeel | Bewijs |
|---|---|---|
| Nuggets is deels oud nieuws | Onjuist, door een fout van SIL zelf | Alle 6 wijzigingen kregen "Changed more than 30 days ago", maar waren 3 tot 6 dagen oud. In Discovery staat dezelfde fout 2 keer. |
| Discovery sluit niets af | Klopt | Alle 1231 vragen staan open. Geen enkele is beantwoord of beoordeeld. |
| Vragen herhalen zich | Klopt | 834 van de 1231 (68%) gaan over e-mailadressen, waarvan 781 uit één run. Van de overige 397 zijn er 297 uniek. |
| Te weinig zoeken naar "waarom" | Klopt, en SIL miste iets | VulnCheck wijzigde 4 records binnen 4 seconden op dezelfde manier. SIL maakte er 4 losse vragen van. |
| Smalle dekking | Deels waar | SIL meldt zelf dat 1206 records andere versies kregen en dat er 48 in de gelezen wijzigingen stonden. |
| Geen volgorde | Deels waar | De nieuwslijst begint met PaperCut (kritiek, aangevallen). De hoofdzin van het resultaat noemt een gewone versiewijziging. |
| "Incomplete fix" mist een tweede bron | Klopt | Eén melding zegt zelf dat ze op één bron rust. Twee steunen op de tekst en de versielijsten van de CVE-records. |
| Tegenstrijdige bewijsstatus | Onjuist gelezen | Het ene veld zegt welk bewijs nodig is, het andere welk bewijs er al is. |

De Discovery-runs zijn van 22 tot en met 25 december. Een deel van de vraagregels is daarna verbeterd. Dit bestand bewijst dus niet hoe een nieuwe run nu scoort.

## Wat ik ga doen

**1. De ouderdom klopt.**
Een wijziging van drie dagen oud krijgt nooit meer het label "more than 30 days ago". Het label volgt de echte datum van de wijziging.

**2. Het belangrijkste nieuws staat ook in de hoofdzin.**
De hoofdzin van Nuggets noemt het eerste nieuwsitem, in dezelfde volgorde als de nieuwslijst. Zonder nieuws blijft de huidige zin staan. Er komt geen score bij.

**3. Gelijktijdige wijzigingen worden één verhaal.**
Drie of meer records die dezelfde uitgever binnen 15 minuten op dezelfde manier wijzigt, worden één bevinding met één vraag, ook bij verschillende producten. Elk record houdt zijn eigen bron. SIL noemt het patroon, maar verzint geen reden.

**4. Discovery scheidt nu van eerder.**
- De pagina toont eerst de vragen uit de laatste run. Oudere vragen staan ingeklapt onder "From earlier runs".
- Het exportbestand krijgt bovenaan een kort overzicht: aantal vragen per soort, uit de laatste run, uit eerdere runs, beantwoord en beoordeeld.
- Er wordt niets verwijderd of automatisch gesloten.

**5. Opnieuw meten.**
Ik doe een nieuwe Discovery en een nieuwe Nuggets-check en zet de uitkomst naast deze twee bestanden. Blijven er veel lege of herhaalde vragen over, dan meld ik welke soort dat is voordat ik meer regels verander.

## Wat ik niet overneem

- Vragen sluiten om een beter cijfer te krijgen.
- Een score of dashboard.
- "Oud" nieuws weglaten, omdat dat oordeel op het foute label rustte.

## Technische details

- **Oorzaak van het label:** `sil_freshness.classify` geeft `historical` voor alles vóór het zoekvenster (hier 3 dagen of 1 dag). `FRESHNESS` in `public.py` vertaalt dat altijd naar 30 dagen. Ik bereken de tekst uit `basis_at` en het moment van de run. De engine zelf blijft ongewijzigd.
- **Bestaande resultaten:** bewaarde bestanden en hun controlegetallen blijven zoals ze zijn. Bij het tonen en in de leesbare export wordt het label opnieuw uit de datums bepaald.
- **Hoofdzin:** `conclude.py`, alleen in de modus `nuggets` en alleen als er nieuwsitems zijn. `validate.py` en `sil.schema.ts` gaan mee als de regel daar wordt nagerekend.
- **Groeperen:** `_together` in `story.py` groepeert nu op product. Er komt een tweede sleutel bij: uitgever, soort wijziging en vorm van de wijziging. De grenzen `CLUSTER_MIN` en `CLUSTER_SPAN` blijven gelijk. `inquiry.py` stelt daarna één vraag.
- **Discovery:** `inquiry.tsx`, `sil.inquiry.ts` en `historyExport` in `sil.report.ts`. Het overzicht is een extra veld.
- **Tests:** één per regel, met de echte gevallen: de datums van CVE-2026-42415, de vier VulnCheck-records, PaperCut als hoofdzin, en laatste tegenover eerdere vragen. Daarna fixtures opnieuw maken, alle tests en lint draaien en op telefoonformaat controleren.
- Eén regel in `src/data/changes.ts`. Alle tekst in de app blijft Engels. Publiceren gebeurt niet.

## Optioneel, later

Gericht zoeken naar de reden van een versiewijziging in het advies of project waar het record zelf naar verwijst. Eerst meten op een vaste set records of dat vaak genoeg iets oplevert, omdat het extra verzoeken kost.
