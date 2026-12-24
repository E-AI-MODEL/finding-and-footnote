# Can the start screen show different kinds of gaps within seconds?

Fixed before the first run, 24 December 2026.

NGBSE takes its starting points from the chain (`lineage_edges` in `sil-config.json`), not from what is new. This measures which
kinds of starting point can be read for many records at once.

| Kind | Question | Read from |
|---|---|---|
| New | What was published last? | CVE Program, `delta.json` |
| Exploited | What did CISA add last? | CISA KEV feed |
| Withdrawn | What was taken back? | GitHub advisories, `is_withdrawn=true` |
| Disagree | Do two sources state another value? (edges E4, E5) | KEV feed against NVD; the maker's CVSS vector against NVD's own |
| Left out | Does a record name a product that its own list leaves out? | CVE record against NVD, rule of `silence.py` |
| Quiet | What is exploited and still not analysed by NVD? | NVD status of all KEV entries |

Two pools, so it is not CISA alone: every entry of the KEV catalogue, whatever its age, and every CVE that NVD changed in the last four days.

**Yardstick**
- Fast enough to read when the page opens: everything the kind needs within 5 seconds and 1 MB compressed.
- Otherwise the kind needs a list that is prepared beforehand.
- A kind without any result is reported as such.

**Limits:** a hit is a starting point, not a finding. Nothing here goes through the journal, the gap engine or a counter-check. One
moment, one network (a GitHub runner, not a phone).
