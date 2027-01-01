<p align="center">
  <a href="https://sil.eaimodel.nl"><img src="docs/images/banner.png" alt="Project SIL. Another day, another 300 CVEs. See what you may have missed, with the source next to it." width="100%"></a>
</p>

<p align="center">
  <a href="https://sil.eaimodel.nl"><b>Open the app: sil.eaimodel.nl</b></a><br>
  Free. No account. No API keys. Nothing to install.
</p>

<p align="center">
  <a href="#what-you-can-do">What you can do</a> ·
  <a href="#a-real-result">A real result</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#the-security-information-chain">The chain</a> ·
  <a href="#sources">Sources</a> ·
  <a href="#limits">Limits</a> ·
  <a href="#run-it-yourself">Run it yourself</a>
</p>

---

A vulnerability is published in one place, corrected in a second and listed as exploited in a third. On the way, things fall off: a date that moved, a version that turned out not to be fixed, a warning that never arrived. We call that **Security Information Loss**, or SIL.

Project SIL compares what NVD, CISA, GitHub, Microsoft and others say about the same vulnerability. The differences become a short digest in everyday words: attacks, fixes that were not enough, and what to ask your team. Every finding links to the records behind it.

<table>
  <tr>
    <td width="33%"><img src="docs/images/home.jpg" alt="Home page: what Project SIL does, and the newest item, a vulnerability in The Events Calendar that is marked as used in attacks and is not on CISA's list"></td>
    <td width="33%"><img src="docs/images/digest.jpg" alt="The digest: four items in everyday words, each with a question for the team, the severity and how many sources say it"></td>
    <td width="33%"><img src="docs/images/nuggets.jpg" alt="The card about Forgejo opened: what it is, why it matters, what to do, who says so and how well known it is"></td>
  </tr>
  <tr>
    <td align="center"><b>The news</b></td>
    <td align="center"><b>The digest, to pass on</b></td>
    <td align="center"><b>The evidence behind it</b></td>
  </tr>
</table>

<sub>Made with the live app on 26 December 2026.</sub>

## What you can do

| | Ask it | You get |
|---|---|---|
| **[Nuggets](https://sil.eaimodel.nl/nuggets)** | What changed, and who has not caught up yet? | Attacks that a record mentions, fixes that were not enough, and critical flaws in products that were attacked before. After the first news it follows corrections of the past week to NVD and to the data behind a scanner. Every item says whether it is new, changed or seen before, and all of it comes as a digest in everyday words to pass on. |
| **[Discovery](https://sil.eaimodel.nl/inquiry)** | What changed, and what is still open? | Changes in recent records, and the questions they leave. Open questions travel to your next Discovery. |
| **[Signal Trace](https://sil.eaimodel.nl/trace)** | What does everybody say about this CVE? | One CVE from source to source: what matches, what differs and what is out of date. |
| **[Agent Trace](https://sil.eaimodel.nl/agent-trace)** | Did an AI agent follow the rule? | A policy, a log or a public repository, from rule to action, and how sure each step is. |

**Also in there**

- **Already patched something?** Type a CVE and see whether that fix was enough.
- **Remember.** Switch on the software you use and its news comes first. Add your version, or open a list of packages, and see whether the record lists it as affected. The app can look by itself and notify you, while it is open.
- **Your feed.** What the app finds by itself comes in as cards, by day. Keep a card from any function, or put it away and the next one takes its place. All of it stays on your device.
- **Take it along.** Every card in every function as text, Markdown or a picture, a report for a colleague, a file for your AI assistant, or all evidence with checksums.

## A real result

From the run in the pictures, 26 December 2026, 14:46 UTC:

> **Already used in attacks: CVE-2026-159194 in Forgejo. CISA's list does not have it.**
>
> **Why it matters.** Rated critical (9.9) by MITRE. An attacker comes in over the network with an ordinary account and can then read data that is not theirs and change data.
>
> **What to do.** The record names 15.0.15 and 17.0.5 as the first versions without this problem. Update, and look for signs of misuse from before the update.
>
> **Who says so.** MITRE says so in the record. It is also in Previdian.

Two records, one difference, and a next step. That CISA's list did not have it is what was read at that moment, not a verdict on CISA.

## How it works

```mermaid
flowchart TD
  S["Public sources"] -->|"only exact, allowed requests"| E
  subgraph B["Your browser"]
    E["<b>NGBSE engine</b><br/>unmodified Python"] --> J["<b>Journal</b><br/>every answer with its checksum"]
    J --> V["<b>Checked twice</b><br/>Python, then TypeScript"]
    V --> R["<b>Result</b><br/>with links to the records"]
    L["Your software list"] -.->|"only changes the order"| R
  end
  classDef box fill:#ffffff,stroke:#8a827b,color:#26211d
  classDef end1 fill:#ffffff,stroke:#b52b16,color:#26211d,stroke-width:2px
  class S,E,J,V,L box
  class R end1
  style B fill:#faf7f5,stroke:#d9d4cf,color:#26211d
```

- **It runs in your browser.** The research engine, [NGBSE](https://github.com/E-AI-MODEL/NGBSE20.3), is Python and runs on Pyodide. A few sources cannot be read by a browser directly; the site passes those requests on, and only fixed ones.
- **No AI writes the news.** Texts are built with fixed rules from what the records say. Deep search is the one place where a model helps: it may choose between next questions that the engine already found.
- **Evidence first.** Every answer of a source is kept with its checksum. A result that does not pass both checks is not shown.
- **No score of our own.** You see the rating that a source gave, and who gave it.

## The security information chain

Security information moves through 17 functions, from the first report to verification and reassessment. SIL follows both the information route and the delivery of the fix, including the places where security tools and teams use that information.

![The 17 functions of the security information chain, with two parallel routes and feedback.](docs/images/security-information-chain.svg)

[Explore all 17 functions, current source coverage and development priorities.](docs/security-information-chain.md)

## Sources

| | |
|---|---|
| **Vulnerability records** | CVE Program, NVD, GitHub Advisories, OSV.dev, EUVD (the EU database) |
| **Used in attacks** | CISA KEV, Microsoft, and other lists through CIRCL in Luxembourg |
| **Chance of an attack** | EPSS by FIRST |
| **Makers and distributions** | Microsoft, Red Hat, Ubuntu, SUSE, CISA ICS |
| **Public attack code** | The lists of Exploit-DB and Metasploit. Only that it exists, never the code |
| **What a product is** | endoflife.date and Homebrew, see [the notices](backend/THIRD_PARTY.md) |

Not every function asks every source. A result names the sources that were read, and the ones that did not answer.

If the Ubuntu web API does not yield a verified record, Discovery, Signal Trace and Agent Trace can read Canonical’s separate [OSV publication](https://github.com/canonical/ubuntu-security-notices) (CC BY-SA 4.0). The record stays attributed to Canonical with its own date and link; the original API status stays visible. This is a fallback representation, not independent corroboration or evidence of complete Ubuntu coverage.

## How current it is, and when sources disagree

- **Read live.** Project SIL keeps no copy of the CVE data. Every check asks the sources at that moment, and every result shows when it was read. After a day it says how old it is.
- **Both values stay visible.** When sources contradict each other you see both, with name and date. The news follows the newest version of the CVE record; severity comes from its author first, then from what others added to the record.
- **The full rules** stand under [When sources disagree](https://sil.eaimodel.nl/how-it-works#disagree), and the changes to the site under [What changed on this site](https://sil.eaimodel.nl/how-it-works#changes).

## Limits

- **It is not complete.** A run reads a limited number of records. Something that is not in a result may still exist.
- **It does not scan you.** It knows nothing about your systems, only what you switch on under Remember.
- **A difference is not a fault.** Two records that disagree do not say which one is right, or that anybody was harmed.
- **We do not claim to be first.** Whether Nuggets is earlier than CISA's list is being measured, with [rules that were written down beforehand](docs/early-protocol.md).

## Your data

Results and your software list stay in your browser. Sources receive the search itself, such as a CVE number. The app explains the rest under [How it works](https://sil.eaimodel.nl/how-it-works#data).

## Run it yourself

You need [Bun](https://bun.sh).

```sh
git clone https://github.com/E-AI-MODEL/finding-and-footnote.git
cd finding-and-footnote
bun install
bun run dev
```

<details>
<summary><b>Tests and checks</b></summary>

```sh
bun run test
bun run lint
bunx tsc --noEmit
bun run build
```

The Python tests need NGBSE at the pinned commit, `9ed53c5ecc8300fada49d9422b9b052471242fc3`, in a folder of its own:

```sh
cd backend/tests
NGBSE_ROOT=/path/to/NGBSE20.3 PYTHONPATH=.. python -m unittest discover -s .
```

The integration checks compare the engine manifest and file hashes against the same checkout used by scheduled news and the Python service. Browser tests read earlier exports and a fresh Python timeline. These checks use fixtures. They do not measure live source availability.

</details>

<details>
<summary><b>Where to find what</b></summary>

| Path | What it is |
|---|---|
| `src/` | The app: pages, checks and exports |
| `src/lib/engine/` | Runs the engine in the browser. `manifest.ts` holds the checksum of every engine file |
| `backend/sil_explorer/` | The layer on top of NGBSE, in Python. It runs in the browser too |
| `public/dossier/` | The SIL dossier: earlier cases. Never used as evidence in a new run |
| [`AGENTS.md`](AGENTS.md) | How the parts fit together, and why |
| [`docs/report-json.md`](docs/report-json.md) | The JSON report, field by field |
| [`docs/downstream-sources.md`](docs/downstream-sources.md) | From the record to scanners and detection rules: sources per function, tests and results |
| [`docs/golden-nugget.md`](docs/golden-nugget.md) | What counts as a golden nugget |
| [`docs/early-protocol.md`](docs/early-protocol.md) | How "early" is measured |
| [`backend/README.md`](backend/README.md) | The optional hosted service |

</details>

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) first, and report a security problem as [SECURITY.md](SECURITY.md) says. The main branch is linked to Lovable: merge there through a pull request, and do not make competing edits in Lovable at the same time.

No license has been chosen yet. Until then you may read the code, but not assume that you may reuse it.

---

<p align="center">Made by <a href="https://www.eaimodel.nl">EAI</a></p>
