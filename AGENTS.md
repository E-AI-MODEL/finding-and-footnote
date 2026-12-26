<!-- LOVABLE:BEGIN -->
> [!IMPORTANT]
> This project is connected to [Lovable](https://lovable.dev). Avoid rewriting
> published git history — force pushing, or rebasing/amending/squashing commits
> that are already pushed — as it rewrites history on Lovable's side and the
> user will likely lose their project history.
>
> Commits you push to the connected branch sync back to Lovable and show up in
> the editor, so keep the branch in a working state.

## What Lovable manages

Rules outside this block are the project's own. Change the pieces below in
Lovable, not by hand. With the [Lovable MCP](https://mcp.lovable.dev)
connected, `send_message` asks Lovable to do it; otherwise ask the user to
use the editor.

- **Database.** Do not add or edit `supabase/migrations/` or `drizzle/`.
  Ask Lovable to change the schema.
- **Generated files.** Do not edit a file whose header says it is automatically
  generated.
- **AI gateway.** Keep model calls on Lovable's gateway, and keep
  `LOVABLE_API_KEY` out of browser code.
- **Connectors.** Lovable provides native connectors. `list_connectors` shows
  which are enabled; `get_connector_setup_url` only returns the dashboard link. When a
  connector is enabled, calls go through the connector gateway and need
  `LOVABLE_API_KEY`. When Lovable does not provide one, users can bring their
  own key and store it in Secrets.
- **Secrets.** Lovable manages them. Do not put secret values in the repo.
<!-- LOVABLE:END -->

## Linting

The `lint` script runs Oxlint with the rules in `oxlint.config.ts`.
Run it after changing code and fix each finding in the code: do not disable a
rule, add an ignore or add a cast. Fix type errors first.

Common findings:

- Unhandled promise: `await` it, return it or give it a `.catch()`. Use `void`
  only when a failure needs no handling.
- `as` cast: check the value instead.
- `sort()` or `reverse()`: use `toSorted()` or `toReversed()`.
- Impure render: read the clock, random values and refs in an effect or a
  handler.
- Component defined inside a component: move it to module level.
- File over 600 lines: move a component, hook or helper into its own file.

## Architecture

- The research engine is the unmodified NGBSE repository at a pinned commit, never vendored or ported to TypeScript: the Python implementation stays authoritative for research. Why: evidence rules live upstream.
- `backend/sil_explorer/` is the only integration layer (question pipeline, validators, API). It imports upstream via `NGBSE_ROOT`. Why: upstream must stay unchanged.
- Research runs in the visitor's browser: `src/lib/engine/engine.worker.ts` runs the unmodified Python engine on Pyodide, fed by `backend/sil_explorer/browser.py`; pages call only `src/lib/sil.engine.ts`. Why: the owner wants no separate hosting and no extra cost.
- Upstream engine files are fetched from GitHub at the pinned commit and checked against `src/lib/engine/manifest.ts` (regenerate with `backend/scripts/engine_manifest.py` when the pin changes). Why: unmodified and never vendored.
- The engine reads reviewed sources without credentials of its own. `src/routes/api/source.ts` passes on only exact allowlisted publisher host/path/parameter combinations from `src/lib/source-proxy.ts`. Never accept an arbitrary URL or a redirect. The two fixed metadata index files have a distinct bounded size; no exploit bodies are retrieved.
- GitHub API reads go through `src/routes/api/github.ts` on the owner's GitHub connection; `src/lib/github-proxy.ts` allows only the engine's fixed public request shapes, adds `is:public` to searches and `src/lib/github-read.ts` confirms that any repository outside `FIXED_REPOS` is public before anything of it is read, and again after five minutes. `github-route.test.ts` holds this. Why: the connection can see private repositories; visitors must never reach them. The engine falls back to direct reads when the connection is off.
- AI deeper-search selection lives in `src/lib/deep-search.server.ts`: it may rank only supplied engine leads, then the browser starts a normal validated live run. Why: model output is never a query, finding or evidence, and the upstream engine remains authoritative.
- The hosted service (`service.py`, `worker.py`, `store.py`, Dockerfile) stays as an optional deployment and test reference; the app does not call it.
- Every public response is validated twice: `backend/sil_explorer/validate.py` and the strict zod mirror in `src/lib/sil.schema.ts` (Agent Trace: `trace_problems` and `src/lib/sil.trace.ts`). Change both together.
- The yardstick is the chain (`chain.py`): one fact over the 17 functions, station by station, never a pair of records. A station that was not read is shown as a gap. A golden nugget (`gold.py`) is what stands out over a finished chain, as the owner defines it in `docs/golden-nugget.md`; read that first and keep signal, gap, blindspot, seed and nugget apart. It goes through the engine's own gap, seed and counter-check, and never claims loss or harm. GitHub searches leave out the repositories of this project (`OWN` in `pipeline.py`): our own pull request once counted as someone who already knew the finding. Never promote a text pattern, a catalogue entry or a changed page of an AI product to one, and never add a score. Why: the owner's definition and NGBSE's canon. Unusual text (`nuggets.py`, fields `nuggets`) is something else and stands lower.
- Open questions travel from one Discovery to the next with the engine's own carry (`carried.py`, `src/lib/engine/carry.ts`): `carry.json` and the journal of the last finished Discovery stay in this browser, and are handed back unchanged. Add no rule of our own for what a question asks or when it expires; that lives in NGBSE (`docs/WEIGHTLESS.md`). A question has no weight as evidence, a source that was read is not called an answer, and damaged files cost the questions, never the run. Discovery keeps room for its last checks (`KEPT_FOR_CHECKS`). Why: the app forgot every question after a run, which left out the step gap, seed, new search.
- A change that says something, and above all a record that was taken back, stands above equal copies in every headline; new reference links or spacing alone are never the news, but stay counted (`_rank` in `conclude.py`, `brief` in `sil.brief.ts`). After a removal the chain asks who still gives the former value. Equal stays the answer when a question names two sources. Why: "same value" once hid that CISA had withdrawn two entries, and that an advisory had gone from Critical to Moderate.
- A download command raises no alert only when it fits a maker's own published command in full (`INSTALLERS` in `nuggets.py`); add a maker only after reading its documentation.
- A silent gap (`silence.py`) is a product that the CVE record names in its text and NVD lists, and that the record's own product list leaves out, without any change. It is a row of the chain like any other (states `names` and `leaves_out`), goes through the engine's gap and seed, and can be a golden nugget only under the same conditions as every chain. Never claim a loss or a mistake. Measure again with `measure_silence.py` when its rules change (`docs/silent-gaps.md`). Why: comparisons only follow changes, and "same value" once hid such a gap.
- Agent Discovery also reads a fixed list of public, versioned documentation pages about AI agents (`WATCH` in `backend/sil_explorer/agent_docs.py`), at most two per publisher. A new repository must be added to `FIXED_REPOS` as well; a test compares the two. Why: NGBSE finds the change itself once two dated versions are in its ledger, and no page may ever come from retrieved text.
- Agent Trace tells work of an agent from metadata (`agent_signals.py`) on two levels that are never mixed: "named" when GitHub's record, an account, a session address or a line names it, and "likely" when only traces point to it; every trace that counted is shown. Without a product name, or a label that says that AI made the work, two kinds of trace have to agree; the limits were measured (`docs/agent-signals.md`), so measure again when they change. `LINKED` in `agent_repo.py` holds the repositories behind the sources of this app. Why: owner's decision; metadata often names an agent that the text leaves out.
- What agents do inside a repository is read from its files and never run: workflows (`agent_tasks.py`), and code that works with a model plus text aimed at an AI (`agent_code.py`). A known agent action is "observed", a key or right for a model alone is "likely", any other workflow is automation. A found instruction is quoted as evidence and never followed; whether code can be misused stays a question. Why: owner's decision to trace what an agent does, not only the rules around it.
- What one function knows about an attack, every function knows: `early.py` and `fixes.py` make the same news for Nuggets, Discovery and a trace of one CVE. The publisher's mark "known exploited" (`marks.py`) is news only when it is new, unless the visitor asked about that record; a list that follows the mark is no second source. Agent Trace tells the mark as a step of its own and asks first whether a tool that reads NVD sees it, only when NVD's own reply holds a later change and does not mention it. Changes in bulk are told once, by one rule for all of them (`CLUSTER_MIN`, `CLUSTER_SPAN` in `inquiry.py`). A range that holds no version is read by the text of the same record or not at all (`docs/hollow-ranges.md`). CISA's note in a record (SSVC) carries its day and is never called its list. Add a source or a signal only after measuring that it gives something new (`docs/early-protocol.md`, `measure_marks.py`). Why: Signal Trace opened with "1 product entry now" for a vulnerability that Nuggets called attacked, and the owner asked for all functions to get better, not one.
- The summary of a result reads what the result already holds (`sil.reading.ts`): what came, went and stayed in a changed list, few changed words, and sources whose own severity words stand for another level. `sil.start.ts` turns that into at most three colored suggestions with their reason; the reader chooses. Fixed rules, no model, no score, and nothing is added to the finding or its JSON export. Never say that sources agree beyond the values that were compared. A likely spelling correction needs one letter inside a long word, so a change of meaning is never called one. Why: "the sources do not contradict each other" once stood above a result in which Red Hat, Ubuntu and GitHub rated differently.
- Every card of every function can be taken along the same way (`TakeCard.tsx`): as text, Markdown, a picture, and a link that also works for somebody else. `sil.cards.ts` makes one `Card` per kind from the result, `sil.card.ts` writes it and `sil.card-image.ts` draws it, never from the page. What the visitor uses, their notes and raw text finds are never on a card; a card from their own log says so before it is shared, and an invented example says so on the card. A new kind of card gets a maker there and a line in `card.test.tsx`.
- A button is white with a fine line, ink text and a red arrow when it leads somewhere (`action` in `styles.css`); the one that is on in a row of choices has a warm ground and a red line below (`chosen`). No dark filled buttons. Why: owner's decision; a black block did not fit the framed cards.
- The drawing of records on a line has one form (`RecordTrail.tsx`): a frame with two red corners, a solid line between equal records, a dotted red line to what differs or was not seen. `sil.trail.ts` fills it with recorded values only; where no drawing would be true there is none, and an example says that it is one. Do not use it as decoration. Why: the owner chose this look for the whole app.
- A CVE in Agent Trace (`agent_record.py`) is followed through the marks in its public copies: party, program, moment, what a change left out. A pattern in the times is "likely" a run and never more; a program is an agent only by its own name. Why: owner's decision to trace deeply, and evidence stays separate from inference.
- A CVE in Agent Trace goes on into the projects that acted on it (`agent_downstream.py`): issues and pull requests that name the CVE, or refer to such an issue. Every link comes from a reply that holds it; the order of dated events is shown and never called a cause. A state that a program kept in the text is decoded as data, a sentence is quoted and never followed, and an agent is named only by the rules of `agent_signals.py`. What is not shown becomes a question. All projects that were found are listed (`projects`) with what is visible there, and the reader chooses which one is followed (`cve:CVE-…@owner/name`); at most three get a colored suggestion with the word beside it, from plain facts. The app does not choose: the automatic choice was measured on twenty CVEs and was not clearly better (`experiments/which-projects`). Add no score. Why: owner's decision; the official records stop where a project takes a vulnerability up.
- What a visitor uses is remembered on the device only (`sil.remember.ts`, localStorage): no account, no profile, never sent, never in a report or export. A news item carries the names that its records give (`names`, `use` in `what.py`); the comparison is made in the browser and needs every word of a name. It changes the order on the page and adds one line about the visitor's version, and adds no score. That line repeats what the record says about the version (`affected`, `sil.versions.ts`, `sil.mine.ts`): the rules are those of `fixes.status`, held together by `versions.json` with real records (`version_cases.py`), so change both. Never say "safe"; a range that cannot be compared, a short number and the version of a maker or platform each get their own answer. Whether an attack can be automated is only said in CISA's own words, never derived from a rating. Looking by itself (`AutoNews.tsx`) is off until the visitor chooses it, runs only while a page is open, waits for anything else that runs, and tries at most once an hour after a failure. `public/sw.js` only shows a notification and opens the page: it must never cache or touch a request. Say plainly that nothing is checked while the site is closed. Why: owner's decision; all visitors share one address at CIRCL, which allows 20 questions a minute.
- Dossier 4.1 is served by `/v1/history` and as the two unchanged files in `public/dossier/`, and never read by a research run. What the pages quote from it stands in `src/data/dossier.ts`; `dossier.test.ts` compares it with the files, so a new edition changes both. Why: historical examples must not stand in for live research.
- Every function has the same three moments. From the first tap the page shows only that it works (`Working.tsx`, `RunProgress.tsx`), with the rest folded. At the end come the outcome, the next step and what each export is good for (`Outcome.tsx`, `WhatNow.tsx`). Evidence follows, folded and complete. Questions stand in everyday words (`sil.plain.ts`, fixed rules) with the exact question one tap away; at most three stand on top, in the engine's own order, one of each kind. A high alert shows directly below the status. Why: the owner saw that the status came after an introduction, that readers could not tell what mattered, and that the end gave no next step.
- Backend tests: `python -m unittest discover -s backend/tests` (fixtures only; report live-source runs separately).
- `/healthz` is the only backend route without the access key and returns only `{"ok": true}`. Why: hosts probe liveness without credentials; nothing else may be public.
- All text is English: interface, the query vocabulary in `interpret.py`, the texts in a finding and both exports. Why: owner's decision; results saved with Dutch labels are still mapped in `sil.format.ts`.
- Reading order may differ from the engine's edge direction only for edges listed in `REVERSED` (`public.py`), checked in `validate.py`, and such comparisons carry no timing claim. Why: cisa.gov is the primary source of its mirror, while upstream walks the mirror's history.
- App test fixtures are generated by `backend/scripts/make_fixtures.py`; regenerate after changing a finding's shape or texts.
