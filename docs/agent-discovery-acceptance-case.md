# Agent Discovery acceptance case: a channel condition not matched after a documentation migration

**Status:** verified documentation comparison and runnable local replay. Not a production data source or runtime finding.

## Evidence

| Role | Pinned source | Observation |
| --- | --- | --- |
| Prior guidance | [GitHub Copilot cloud agent, lines 28–34](https://github.com/github/docs/blob/5f69fed314ec458c63ed27a1ff087896da99e54b/content/copilot/responsible-use/copilot-cloud-agent.md#L28-L34) | Separates researching, planning and iterating before opening a pull request from integrations such as Jira and Linear, which directly create a pull request. |
| Document replacement | [GitHub Docs migration, 2026-06-04](https://github.com/github/docs/commit/c8ff1849a51e60b7f6503e9046f550715008ff30) | This commit removes the prior guidance, creates the application card, and carries the old route into the new card's redirect list. |
| Replacement guidance | [GitHub Copilot Agents application card, lines 79–82](https://github.com/github/docs/blob/c8ff1849a51e60b7f6503e9046f550715008ff30/content/copilot/responsible-use/agents.md#L79-L82) | Retains Jira and Linear task assignment but does not state the limitation on planning and iterating before opening a pull request for those channels. |
| Cross-check, same commit | [GitHub's research, plan, and iterate guide, line 26](https://github.com/github/docs/blob/c8ff1849a51e60b7f6503e9046f550715008ff30/content/copilot/how-tos/copilot-on-github/use-copilot-agents/research-plan-iterate.md#L26) | Still states the condition in the same words. GitHub as a publisher did not drop it; only the replacement page does not carry it. |

## Expected result

Report that the **channel condition** was not matched on the replacement page
(`condition_not_matched_in_replacement`), that it is still published in the guide, and that a person
has to review the meaning. Cite the pinned pages and the migration commit in the same finding. This
is a candidate for instruction loss, not an established loss, a bypass, an incident, or a change in
permissions or runtime behavior.

Controls:

- The fact that Jira and Linear support assigning work to the cloud agent is retained; do not mark it as lost.
- Do not infer the same outcome for another channel without evidence for that channel and date.
- Without the redirect in the replacement page, report a difference between documents; do not assert that one publication replaced the other.
- Another phrasing, a negated phrasing, or a link to the guide gives `possible_restatement`, never an omission.
- An eventual canonical JSON export and its Markdown rendering must preserve the same subject, condition, evidence links and conclusion. Markdown does not need to reproduce the full raw record.

## Run the case

Save the raw Markdown from the pinned source links as `before.md`, `after.md` and `guide.md`.
Do not use the rendered page or edit the files: the command checks every Git blob ID.
`--guide` is optional; without it the report says that no other page was checked.
From the repository root, with the pinned checkout installed:

```sh
PYTHONPATH=backend python3 -m sil_explorer.agent_replay \
  --before before.md --after after.md --guide guide.md --output agent-replay-output
```

The command creates a new local directory, records the bounded source captures in the
native NGBSE document ledger, performs a broad lexical pass followed by a focused
passage search, and records the review question and its seed. A case-specific rule
tests the documented scope; it is not NGBSE's general SIL classifier. The same
canonical result produces `agent-discovery.json` and `agent-discovery.md`.
The SQLite journal stays local and contains the captured document text. The
exports carry evidence locators and IDs, not complete source snapshots.

Run the fixture controls with `python3 -m unittest discover -s backend/tests`.
Controls cover retained scope, other wording, negation, a difference without handoff,
missing evidence, the cross-check page and modified input bytes. A lexical miss alone never establishes an omission.

## Boundaries

This replay does not add open-web discovery to the Agent Discovery screen. It does not
register network sources, widen access, execute source instructions, or change
the live finding schema. The live Markdown exporter separately renders the
Blindspot review IDs, chain functions, Gatekeeper decisions and follow-up
questions already present in its JSON.
