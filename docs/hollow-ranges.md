# Ranges that hold no version

Found on 26 December 2026, while looking at a Discovery on the live site that told the same thing about eight Chrome records.

## What it is

A CVE record gives an affected range as a start (`version`) and an end (`lessThan`). By the [rules of the format](https://github.com/CVEProject/cve-schema/blob/main/schema/docs/versions.md) the start counts and the end does not. When both are the same version, the range holds nothing.

Chrome records are written like that:

```json
{ "version": "159.0.8154.58", "status": "affected", "lessThan": "159.0.8154.58", "versionType": "custom" }
```

The text of the same record says "prior to 159.0.8154.58". A person reads the right thing. A program that only reads the list finds no affected version. About a quarter of the texts also names one system ("on Android"), and the list leaves that out too.

## How often

Measured with `backend/scripts/measure_marks.py` on the CVE list of 25 December 2026, records of 2026 only.

| Publisher | Records with such a range | Text of the record says which versions |
|---|---|---|
| Chrome | 4,927 of 4,940 | in all of them |
| Tanium, Microsoft, HackerOne, Cisco and GitHub | 128 together | in 1 |

This counts what the records hold. What scanners do with it was not looked at, and nobody is said to have missed anything. Whether others have described this before was not looked up.

## What the app does with it

- **By the text, or not at all.** The range is read as "before X" only when the text of the same record says "prior to", "before" or "earlier than" that same version. Otherwise the versions cannot be compared, and the app says so.
- **With the system.** When the text says "on Android", the product is called "Chrome on Android", and an answer about the visitor's version says that it is for that system only.
- **It is told.** News and stories about such a record name what the list does not say.

Before this, the app told somebody with Chrome 150 that a record did not list that version. And a first fixed version that moved, as on 23 December 2026 from 158.0.8127.107 to 159.0.8154.58, was not seen as news.
