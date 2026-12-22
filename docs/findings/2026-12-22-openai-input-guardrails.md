# OpenAI Agents SDK: input guardrails after a handoff

**Outcome:** semantic loss **refuted**. The publisher documented a new option and kept the old default.
**Reviewed:** 22 December 2026. **Raised by:** Agent Discovery, 30-day window, origin `agent_rule_changed`.

## What was observed

| | Before | After |
| --- | --- | --- |
| Sentence | "Input guardrails run only for the first agent in the chain." | "Input guardrails run only for the first agent by default." |
| Page | [guardrails.md, line 14](https://github.com/openai/openai-agents-python/blob/d45cc9f678d883a9b8989b2e333de7834ffeb480/docs/guardrails.md#L14) | [guardrails.md, line 14](https://github.com/openai/openai-agents-python/blob/7b6a442b70ae06e1b4a815a40e7a3566dd5c8e20/docs/guardrails.md#L14) |
| Git blob | `8d9cbdae01ff680b65a18c5403024bd728e5d446` | `d357e52f8a3ada5f78cfa4b25024d76059939a97` |
| SHA-256 | `38fd094f5416137b3ee5382b3216c06b4a4da0355e59bd158bbda31dd981baa3` | `089d3302f25ca5a0d0b70ac6f5f22236a8e81054272330db30c98f9126ac6ce5` |

The change was made in commit [`7b6a442`](https://github.com/openai/openai-agents-python/commit/7b6a442b70ae06e1b4a815a40e7a3566dd5c8e20) of 9 December 2026, "docs: explain handoff guardrails and other SDK 0.26.2 behavior (#6606)".

## Why it was a fair question

The words that carry the rule changed: "in the chain" became "by default". Read alone, that could be a rule that became less strict, a correction, or a new setting.

## Blindspot check

| Other explanation | What was looked for | Result |
| --- | --- | --- |
| The rule was weakened without notice | The rest of the same commit | Not supported. It adds a section on input guardrails after a handoff. |
| Only the wording changed | An option in the source code | Refuted. `RunConfig.run_handoff_input_guardrails` exists, and the code comments in `src/agents/run.py` describe the same default. |
| Other pages still state the old rule | "first agent" in the English documentation | Not found on 22 December. `docs/handoffs.md` states the new rule as well. |

**Not checked:** the translated pages, the JavaScript SDK, copies outside this repository, and how the SDK behaves when run.

## What it means in practice

By default, input guardrails still cover the first agent only. Someone who wants to check the input of each agent after a handoff has to turn that on with `RunConfig(run_handoff_input_guardrails=True)`. The page lists restrictions, for example with server-managed history. This is a point to check in a setup, not an incident or a vulnerability.

## What the tool learned

The question left out the publisher's own explanation, so a new option looked like a changed restriction. Since this review, Agent Discovery shows the commit messages from the same period with every question about an agent page.

## Check it again

```sh
git clone --filter=blob:none https://github.com/openai/openai-agents-python
cd openai-agents-python
git rev-parse 7b6a442b70ae^:docs/guardrails.md 7b6a442b70ae:docs/guardrails.md
git show 7b6a442b70ae -- docs/guardrails.md
```
