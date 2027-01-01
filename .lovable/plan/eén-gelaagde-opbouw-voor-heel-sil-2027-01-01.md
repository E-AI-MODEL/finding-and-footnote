# Eén gelaagde opbouw voor heel SIL

## Waar het misgaat

Gemeten op telefoonformaat (393 × 706), met echte onderzoeken:


| Scherm                           | Lengte           | Knoppen en links | "What now?" staat na |
| -------------------------------- | ---------------- | ---------------- | -------------------- |
| Startschermen                    | 1 tot 1,5 scherm | 1 tot 10         | n.v.t.               |
| &nbsp;&nbsp;Nuggets, resultaat | 3,3 schermen     | 16               | 2,2 schermen         |
| Agent Trace, resultaat           | 5,5 schermen     | 35               | 4,6 schermen         |
| Discovery, resultaat             | 13,3 schermen    | 82               | ruim 10 schermen     |


De startschermen zijn dus niet het probleem. Het gaat mis na de eerste actie:

1. **Alles staat op één laag.** Nieuws, uitkomst, verhaal, vragen, bewijs, export en een nieuw onderzoek staan onder elkaar. Dezelfde bevinding komt in Discovery tot vier keer terug.
2. **Alle knoppen wegen even zwaar.** Kopiëren staat net zo prominent als verdergaan.
3. **Het spoor breekt na stap 1.** Een vraag uit Discovery opent een los resultaat. Daar staat niet welke vraag je stelde, en er is geen weg terug. In Discovery staat de vraag daarna nog gewoon op "Open".
4. **Het menu volgt de opbouw niet.** Remember zit in de pagina Nuggets verstopt. Open vragen staan alleen onderaan Discovery.

## De nieuwe logica: vier lagen

Elke laag beantwoordt één vraag. Je gaat met één tik dieper en met één tik terug.

```text
1 START       Wat wil ik weten?        zoeken, of een functie kiezen
   |
2 OVERVIEW    Wat kwam eruit?          één hoofdzin + maximaal 5 regels
   |
3 ITEM        Wat betekent dit?        één bevinding of vraag, één vervolgstap
   |
4 EVIDENCE    Hoe weten we dit?        alle bronnen, versies en controles

   Vervolgstap in laag 3 -> onderzoek -> terug bij hetzelfde item,
   met wat die stap opleverde en de volgende stap
```

Dit geldt voor Discovery, Nuggets, Signal Trace en Agent Trace. De namen blijven zoals ze zijn. Er verdwijnt geen informatie: alles krijgt één vaste plek.

### Laag 2: Overview

- Eén hoofdzin, wanneer het gelezen is, en of een bron ontbrak.
- Maximaal vijf regels, elk met een soort (News, Golden nugget, Change, Difference, Question) en één zin. Elke bevinding staat er één keer. De volgorde is die van de motor; er komt geen score.
- "Show all" opent de volledige lijst, gegroepeerd per soort.
- Een hoog alarm staat altijd bovenaan.
- Een nieuw onderzoek starten wordt een kleine knop bovenaan in plaats van een blok boven het resultaat.

### Laag 3: Item

- Wat er is, waarom het telt en wat je kunt doen.
- Eén hoofdknop. Andere vervolgstappen staan onder "Other ways to look further".
- Onderaan: vorige en volgende item, zodat je niet steeds terug hoeft.

### Laag 4: Evidence

- De huidige vergelijkingen, versies, tijdlijn, controles en vingerafdrukken, op een eigen scherm.
- Bewijs bij één item opent direct op de juiste plek.

## Doorgaan na stap 1

- Elk vervolgonderzoek onthoudt waar het begon: welk resultaat, welk item en welke vraag.
- Na afloop kom je terug bij dat item. Daar staat "What this step added", of eerlijk dat er niets nieuws bij kwam.
- Daaronder staat de volgende stap: dieper zoeken, de projecten volgen of de volgende vraag. Jij kiest.
- Een onderzochte vraag krijgt het label "Looked into". Dat betekent niet beantwoord: SIL sluit niets zelf. Jij kiest Confirmed, Refuted of Still unclear.
- Zijn er geen stappen meer, dan staat er wat openblijft en waarom openbare bronnen daar ophouden.

## Menu

Op de telefoon komt een vaste balk onderaan, op een computer dezelfde keuzes bovenaan:

```text
Discovery   |   Nuggets   |   Trace   |   Yours
                              |            |
                         Signal Trace    Open questions
                         Agent Trace     Your feed
                                         Saved results
                                         Remember
```

- Achtergrond (How it works, Research cases, Research dossier) blijft in het menu rechtsboven.
- Binnen een item maakt de balk plaats voor "terug" en de hoofdknop. Er staan nooit twee balken.
- Remember krijgt een eigen scherm.
- De startpagina behoudt intro, zoekveld, functies, bronnen en nieuws.

## Knoppen


| Soort      | Regel                                                                    |
| ---------- | ------------------------------------------------------------------------ |
| Verdergaan | Eén per scherm, altijd op dezelfde plek, met rode pijl                   |
| Openen     | De hele regel is aantikbaar, zonder losse knop                           |
| Meenemen   | Eén knop "Share" per scherm: kopiëren, afbeelding, link, rapport         |
| Beheren    | Eén knop "More": bewaren, wegleggen, opnieuw uitvoeren, alles exporteren |


Dezelfde handeling heet overal hetzelfde.

## Volgorde van bouwen

1. Lagen en knopregels als gedeelde onderdelen, eerst toegepast op Discovery.
2. Vervolgonderzoek dat terugkeert naar het item, met opbrengst en volgende stap.
3. Dezelfde opbouw voor Signal Trace, Nuggets en Agent Trace.
4. Het nieuwe menu, Yours en Remember.
5. Opnieuw meten met echte onderzoeken.

## Wanneer het goed is

- Elk overzicht is hoogstens 2 telefoonschermen lang, met hoogstens 12 knoppen en links.
- De eerste vervolgstap is zichtbaar zonder scrollen.
- Geen bevinding staat twee keer op hetzelfde scherm.
- Twee vervolgstappen achter elkaar werken in alle vier functies, inclusief de weg terug en de terugknop van de telefoon.
- Alles wat nu in een resultaat staat, blijft bereikbaar. Oude links, bewaarde resultaten en geopende rapporten werken nog.

## Wat dit verandert aan eerdere afspraken

Op 21 december koos je één doorlopende resultaatpagina zonder tabbladen. Die vervalt: het worden lagen waar je in en uit gaat. Er komen geen tabbladen terug.

## Niet in dit plan

Andere onderzoeksregels, nieuwe bronnen, een score of dashboard, en publiceren.

## Technische details

- **Lagen in het adres:** zoekparameters `item` en `view=all|evidence` op `/inquiry`, `/nuggets`, `/result/$id` en `/agent-trace`, met `push`, zodat terug en delen werken. Bestaande `ref`, `proof` en `#evidence` openen laag 4. Een onbekend `item` valt terug op Overview.
- **Overzicht:** nieuw `src/lib/sil.items.ts` maakt uit een `Finding` of Agent Trace één lijst `{ key, kind, title, why, next }`, zonder dubbelen. Het hergebruikt `inNews`, `untold`, `startPoints`, `topQuestions`, `silentGaps` en `sil.cards.ts`. Geen nieuw oordeel, geen wijziging in Python of in het publieke schema.
- **Onderdelen:** `Overview`, `ItemView`, `ActionBar`, `ShareMenu`, `MoreMenu`. `NewsView`, `StoryView`, `GoldView`, `NuggetBody` en `FindingView` worden gesplitst en hergebruikt in laag 3 en 4. `InquiryCard` verhuist uit `inquiry.tsx`.
- **Terugkoppeling:** "Look into this" geeft nu alleen `gap` mee en geen `parentId`. `startRun` en de bewaarde run krijgen een optionele `origin` (pagina, run, item, vraag-id); oude runs blijven leesbaar. `deeperGain` bepaalt de opbrengst. "Looked into" wordt afgeleid uit die koppeling en niet als oordeel opgeslagen. Beoordelen blijft via `reviewInquiry`, met de bestaande eisen aan bewijs.
- **Agent Trace:** een vervolgtrace houdt de vorige in het geheugen van het tabblad, omdat deze traces niet worden opgeslagen.
- **Bewaren:** het startpunt moet vindbaar blijven zolang een vervolg ernaar verwijst; is het toch weg, dan zegt het scherm dat.
- **Menu:** `sil.places.ts` blijft de enige lijst. Nieuwe routes `/yours` en `/remember`; `/nuggets#remember` verwijst door. De telefoonbalk houdt rekening met de veilige zone en het toetsenbord.
- **Tests:** één regel per test: geen dubbelen, maximaal vijf regels, niets valt weg uit "Show all", terugkeer naar het juiste item, en "Looked into" is nooit "answered". Daarna Playwright op 320, 393 en 1280 px en een toegankelijkheidscontrole.
- **Vastleggen:** de regels over de drie momenten, drie nieuwslagen en knoppen in `AGENTS.md` bijwerken, plus een regel in `src/data/changes.ts`.