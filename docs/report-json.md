# Het gegevensbestand van een resultaat (JSON)

"Deel gegevens (JSON)" op een resultaat geeft één bestand met dezelfde bevinding en dezelfde bewijsnummers als het scherm en het tekstverslag. Het bestand is alleen-lezen te openen via **Resultaten → Open een verslag (JSON)**; daarbij wordt geen bron opnieuw opgevraagd.

Fictief voorbeeld (alle waarden zijn verzonnen): [`voorbeeld-verslag.json`](./voorbeeld-verslag.json).

| Sleutel | Inhoud |
| --- | --- |
| `schema` | Versie van dit bestand: `sil-explorer/report/v1`. |
| `engine` | Zoekmotor (`name`, `repository`, `commit`) en de regelversie van de bevinding (`rules`). |
| `status`, `checked_at` | `final` of `interim` (tussenstand), en het moment van controle. |
| `scope` | De afgebakende vraag: `identifiers`, `fields`, `publishers` (in de gevraagde volgorde), `directed`, `window_days`, `records`, `examined_records`. |
| `conclusion` | Drie gescheiden uitkomsten: `outcome` (gevraagde feit), `relation` (bewijs van de relatie, met `relation_url`), en `sentence` met `limit`. `loss` is `not_claimed`, `normal_delay` of `candidate`; nooit "aangetoond". `trails` noemt de beweringen die het antwoord dragen. |
| `claims[]` | Eén bewering per vergelijking: `statement`, `result`, `relation` en per `values[]` de bron, waarde, `published_at` (publicatiedatum), `version_at` (versiedatum), `retrieved_at` (ophaaldatum), `url` en het bewijsnummer `evidence` (bijvoorbeeld `B3`). `in_question` zegt of de bewering binnen de vraag valt. |
| `evidence[]` | Bewijsstukken met vast nummer `number`, `source_url`, `fixed_version` (commit van de bron, of `null` als er geen vaste bronversie is), `fragment` en `sha256` (aanvullend). |
| `coverage[]` | Per bron: `examined`, `partly`, `not_examined` of `not_found`, met `detail`. |
| `source_status[]` | Per host: aantal opgehaalde antwoorden en problemen. |
| `limitations[]` | De beperking van het antwoord en wat niet is vastgesteld. |
| `finding` | De gecontroleerde bevinding zelf (`sil-explorer/finding/v2`); hieruit zijn alle andere sleutels afgeleid. |

Het bestand bevat geen vraagtekst, prompts, sleutels of logboeken. Een pijl (`relation.directed: true`) staat er alleen bij een overdracht die de controle heeft doorstaan.
