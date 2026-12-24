# Silent gaps

A chain follows a fact that changed. Something that was never written down changes nothing, so no comparison shows it. A result of 22 December 2026 said "same value" about CVE-2022-26771 while its own evidence held this: the CVE record names iOS, iPadOS and tvOS in its text and lists only watchOS as affected. `backend/sil_explorer/silence.py` looks for that kind of gap.

## When the app speaks up

All three sides must be in the captured files:

1. the CVE record names the product in its own text;
2. the product list of that record leaves it out, and does list another product that NVD knows from the same vendor;
3. NVD lists the product as vulnerable.

Left alone: a list that says nothing ("n/a", "Multiple Products"), a list with other names, a system under an application, a part of a listed product, a product of another vendor. Affected versions are not judged here.

## From gap to seed

| Step | What happens |
|---|---|
| Gap | The pipeline records a `[silence]` claim of type hypothesis with both observations as context. The engine's gap detector makes the gap. |
| Seed | The engine's planner makes a weightless candidate. |
| Asked in the same run | Does a public alert name only the short list? Was it reported at `CVEProject/cvelistV5`? Does the list of EUVD have the same gap? |
| Outcome | Each place is a station: names it, leaves it out, cannot be compared, not seen. |
| Later | A next result on the same device says since when the gap was seen. |
| Chosen by the reader | The open question starts a deeper search, "<CVE> affected versions". That run asks on in the same way. |

It is a question. The maker can have a reason or use another name. It stands in the chain, at the step that leaves the product out. It is a golden nugget only when every condition in `gold.py` holds: a recorded gap, a seed, a Blindspot review with a counter-check, no recent change by the maker, no issue at `CVEProject/cvelistV5` that names the record, and no public issue that names both the missing and the listed product. Otherwise the condition it misses stands with it. Loss is not claimed.

## Measured on real records, 24 December 2026

`backend/scripts/measure_silence.py`. CVE records from `CVEProject/cvelistV5`, NVD records from the public mirror `fkie-cad/nvd-json-data-feeds` (not NVD itself).

| Set | Records | Comparable | Hits |
|---|---:|---:|---:|
| CISA KEV catalog 2026.12.23, all entries | 1867 | 1215 | 33 |
| Drawn at random from 2020-2025, not in KEV (seed 20261224; 4190 numbers drawn, 2384 exist on both sides) | 2384 | 1346 | 20 |

- 23 of the 33 are Apple records. In 9 of those only iPadOS is missing next to iOS, which is a milder case. In 9 others iOS itself is missing, for example CVE-2021-30665 and CVE-2022-42856.
- **The rules were adjusted on the first set.** It gave 39 hits before; six were a part, a host system or two names written as one. The second set was drawn afterwards and changed nothing in the rules.
- Hits that look like a matter of naming or scope to the assistant who read them: Exchange Server (2017-8540), SAP NetWeaver (2022-22536), GeoTools (2024-36401, 2026-120705), Operation Bridge (2020-11854), Platform LSF (2020-4278). Nobody else has judged the hits.
- What is missed was not measured. A third of the KEV records could not be compared.

## Not done

- No live run in a browser with this version.
- Its question does not travel to the next Discovery: the engine knows no next step for this kind of claim. All steps the app knows are asked in the run that finds the gap. A later result recognises the same gap as long as the earlier result is still on the device (three days, or longer when saved).
- Other lists (GitHub, OSV.dev, distributions) are not compared.
- Who matched on the short list (N10) and decided on it (N12) is not public. That stays the open question.
