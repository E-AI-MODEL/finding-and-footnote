# Results-first research with AI-guided deeper searches

## Product outcome

Make the result page about concrete, checked findings. AI supports discovery behind the scenes; it does not write conclusions, add commentary sections, or decide what counts as evidence.

## 1. Remove uncertainty noise

- Remove the result-page sections “Wat we niet weten” and “Vragen die nog openstaan”.
- Replace the separate open-question and follow-up lists with one primary action: **Zoek dieper**.
- Remove “Wat we niet weten” and open questions from downloaded Markdown reports; retain the answer, comparisons, sources and evidence.
- Remove the “Wat we niet weten” block from historical archive cards and exclude that text from their copy action. The original dossier link remains available.
- Update homepage copy to promise deeper checked research instead of presenting open questions as a feature.
- Keep necessary operational warnings when sources fail, research is partial, or no checked result exists. Do not hide failed sources or present partial research as complete.

## 2. Add AI-guided deeper research

- Show **Zoek dieper** only on a completed result with at least one useful engine-generated lead.
- On each click, allow at most one AI selection and one new bounded live research run; never start an automatic chain.
- Let AI rank the existing leads derived from the validated result’s open questions and related records. It may select a candidate ID only: it cannot invent a query, URL, source, host or finding.
- Start the selected lead through the existing browser research engine and open the new checked result. Keep the original result available and add a compact link back to it from the deeper result.
- Do not display AI-generated prose in the result. Visitors see only the new validated findings and their sources.
- If AI is unavailable, out of credits, rate-limited, or returns an invalid selection, use the existing deterministic lead order for the requested deeper search. Log the AI failure, do not automatically retry it, and never substitute generated text for research.
- Preserve the current source allowlist, GitHub public-data restrictions, runtime limits and one-active-run browser behaviour.

## Technical implementation

- Add `@lovable.dev/ai-gateway@latest`, discover workspace models, generate the workspace declarations and use the default `openai/gpt-6-astra` Responses model. Inspect the generated request and stream types before implementation.
- Add a server function and server-only helper for lead selection. Consume the streamed response fully on the server and validate the returned candidate ID against the submitted candidates.
- Send only the interpreted scope, validated result summary and bounded candidate list. Never send or retain the visitor’s raw question.
- Keep the upstream NGBSE repository unchanged and keep `max_model_calls` at zero inside research runs. AI orchestrates a subsequent run; it is not evidence and does not join the validation pipeline.
- Reuse the existing local IndexedDB results. Add only optional local parent-run metadata for the back link; no account, cloud database or cross-device storage is needed.
- Keep `open_questions` and `not_established` in the validated internal result for auditability and lead generation, but stop presenting them as editorial sections. No public finding-schema change is required.
- The existing engine already bounds a run to 3 rounds, 10 searches, 110 requests and 270 seconds. A deeper search starts another normal bounded run rather than weakening those limits.

## Tests and verification

- Add focused tests proving that AI can select only a supplied candidate, invented selections are rejected, failures fall back without an AI retry, and no model text enters a finding or its evidence.
- Update formatting tests so downloads contain concrete results but no “Wat we niet weten” or open-question sections.
- Verify that partial and rate-limited runs still show their operational warnings.
- Run the frontend and backend test suites, lint and typecheck.
- In desktop and phone browser checks, open a real live result, confirm the uncertainty sections and follow-up lists are gone, activate **Zoek dieper**, and verify that a new live checked result opens with a working back link.
- Exercise AI success and failure paths and inspect the AI request log; report the actual recorded test cost rather than predicting a fixed price.
- Leave publication for a separate explicit owner request.
