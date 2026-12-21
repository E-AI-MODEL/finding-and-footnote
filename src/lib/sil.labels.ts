import type { BackendProblem, Comparison, Finding, RunStatus } from "./sil.schema";

export const EVIDENCE_STATUS: Record<Finding["evidence_status"], { text: string; sign: string }> = {
  difference_observed: { text: "De bronnen melden niet hetzelfde", sign: "≠" },
  change_observed: { text: "De bron heeft de melding aangepast", sign: "Δ" },
  equal_in_examined_records: { text: "Geen verschil gevonden in wat is bekeken", sign: "=" },
  not_directly_comparable: { text: "Naast elkaar gezet; niet één-op-één te vergelijken", sign: "≈" },
  none: { text: "Niets kunnen vergelijken", sign: "–" },
};

export const RESULT: Record<Comparison["result"], { text: string; sign: string }> = {
  changed: { text: "Gewijzigd", sign: "≠" },
  different: { text: "Verschillend", sign: "≠" },
  equal: { text: "Gelijk", sign: "=" },
  earlier_value_shown: { text: "Toont nog de oude waarde", sign: "≠" },
  new_value_shown: { text: "Toont de nieuwe waarde", sign: "=" },
  both_values_shown: { text: "Toont beide waarden", sign: "±" },
  value_not_found: { text: "Waarde niet gevonden", sign: "?" },
  not_directly_comparable: { text: "Niet één-op-één te vergelijken", sign: "≈" },
};

type Outcome = NonNullable<RunStatus["outcome"]> | "in_progress";

export const OUTCOME: Record<Outcome, { title: string; text: string }> = {
  in_progress: { title: "Tussenstand", text: "De controle loopt nog. Dit is wat tot nu toe klaar is." },
  completed: { title: "Afgerond", text: "" },
  partial: { title: "Gedeeltelijk afgerond", text: "Niet alles kon worden nagekeken. Je ziet wat wel is gelukt." },
  no_sources: { title: "Niets gevonden", text: "We vonden geen bronnen bij deze vraag. Dat betekent niet dat er niets aan de hand is." },
  no_difference: { title: "Geen verschil gevonden", text: "Dit geldt alleen voor wat is bekeken." },
  insufficient_evidence: { title: "Te weinig gevonden", text: "Er was te weinig om de bronnen eerlijk te vergelijken." },
  source_unavailable: { title: "Bronnen niet bereikbaar", text: "De bronnen gaven geen antwoord. Probeer het later opnieuw." },
  rate_limited: { title: "Te veel aanvragen", text: "De bronnen laten even geen nieuwe aanvragen toe. Probeer het over een uur opnieuw." },
  timeout: { title: "Tijd op", text: "De vijf minuten zijn om. Je ziet wat tot dan toe is gevonden." },
  cancelled: { title: "Gestopt", text: "Je hebt de controle gestopt. Je ziet wat tot dan toe is gevonden." },
  backend_error: { title: "Mislukt door een storing", text: "Er ging iets mis aan onze kant. Stel je vraag opnieuw." },
};

export const PROBLEM: Record<BackendProblem, string> = {
  not_configured:
    "Controleren kan nu niet: de dienst die de bronnen ophaalt is nog niet aangesloten.",
  backend_unavailable:
    "Controleren kan nu even niet: de dienst die de bronnen ophaalt is niet bereikbaar. Probeer het later opnieuw.",
  busy: "Het is nu te druk. Probeer het over een paar minuten opnieuw.",
  rejected: "Deze vraag is te kort of te lang. Gebruik 3 tot 600 tekens.",
  not_found: "Dit resultaat bestaat niet meer.",
  invalid_response: "Het antwoord kwam beschadigd binnen en is daarom niet getoond. Probeer het opnieuw.",
};

export const STEPS = [
  ["preparing", "Voorbereiden"],
  ["searching", "Bronnen zoeken"],
  ["fetching", "Meldingen ophalen"],
  ["comparing", "Vergelijken"],
  ["checking", "Nakijken"],
] as const;

export function isActive(run: RunStatus): boolean {
  return run.state === "queued" || run.state === "running";
}

/** What one line of a run list says about a run, in words. */
export function runStateText(run: RunStatus): string {
  if (run.state === "queued") return "In de wachtrij";
  if (run.state === "running") return run.cancel_requested ? "Bezig met stoppen" : (STEPS.find(([key]) => key === run.phase)?.[1] ?? "Bezig");
  return OUTCOME[run.outcome ?? "cancelled"].title;
}

export function runTitle(scope: RunStatus["scope"]): string {
  if (scope.identifiers.length > 0) return scope.identifiers.join(", ");
  if (scope.keywords.length > 0) return `Gezocht op: ${scope.keywords.join(", ")}`;
  return "Algemene vraag";
}
