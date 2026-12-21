import type { BackendProblem, Comparison, Finding, RunStatus } from "./sil.schema";

export const EVIDENCE_STATUS: Record<Finding["evidence_status"], { text: string; sign: string }> = {
  difference_observed: { text: "Verschil waargenomen in de onderzochte records", sign: "≠" },
  change_observed: { text: "Wijziging waargenomen bij de bron", sign: "Δ" },
  equal_in_examined_records: { text: "Geen verschil in de onderzochte records en velden", sign: "=" },
  not_directly_comparable: { text: "Naast elkaar gezet, niet rechtstreeks vergelijkbaar", sign: "≈" },
  none: { text: "Geen vergelijking vastgesteld", sign: "–" },
};

export const RESULT: Record<Comparison["result"], { text: string; sign: string }> = {
  changed: { text: "Gewijzigd", sign: "≠" },
  different: { text: "Verschillend", sign: "≠" },
  equal: { text: "Gelijk", sign: "=" },
  earlier_value_shown: { text: "Toont de eerdere waarde", sign: "≠" },
  new_value_shown: { text: "Toont de nieuwe waarde", sign: "=" },
  both_values_shown: { text: "Toont beide waarden", sign: "±" },
  value_not_found: { text: "Waarde niet gevonden", sign: "?" },
  not_directly_comparable: { text: "Niet rechtstreeks vergelijkbaar", sign: "≈" },
};

type Outcome = NonNullable<RunStatus["outcome"]> | "in_progress";

export const OUTCOME: Record<Outcome, { title: string; text: string }> = {
  in_progress: { title: "Tussentijds resultaat", text: "Het onderzoek loopt nog. Dit zijn de vergelijkingen die al zijn gecontroleerd." },
  completed: { title: "Afgerond", text: "" },
  partial: { title: "Gedeeltelijk afgerond", text: "Niet alle bronnen of stappen konden binnen de grenzen worden onderzocht." },
  no_sources: { title: "Geen relevante bronnen gevonden", text: "Dat er niets is gevonden, betekent niet dat er geen informatieverlies bestaat." },
  no_difference: { title: "Geen verschil waargenomen", text: "Dit geldt alleen voor de onderzochte records en velden." },
  insufficient_evidence: { title: "Onvoldoende bewijs", text: "Uit de opgehaalde records kon geen onderbouwde vergelijking worden opgebouwd." },
  source_unavailable: { title: "Bron niet beschikbaar", text: "De bronnen waren niet bereikbaar. Er is geen eerder voorbeeld in de plaats getoond." },
  rate_limited: { title: "Limiet van de bron bereikt", text: "De bronnen weigerden de verzoeken wegens een limiet. Probeer het later opnieuw." },
  timeout: { title: "Tijdslimiet bereikt", text: "De beschikbare onderzoekstijd is verstreken. Hier staat wat tot dat moment is vastgesteld." },
  cancelled: { title: "Gestopt", text: "Je hebt het onderzoek gestopt. Hier staat wat tot dat moment is vastgesteld." },
  backend_error: { title: "Afgebroken door een storing", text: "Het onderzoek is afgebroken door een storing. Er is geen eerder voorbeeld in de plaats getoond." },
};

export const PROBLEM: Record<BackendProblem, string> = {
  not_configured:
    "Live onderzoek is nu niet beschikbaar: de onderzoeksdienst is nog niet gekoppeld. Er worden geen eerdere voorbeelden in de plaats getoond.",
  backend_unavailable:
    "Live onderzoek is nu niet beschikbaar: de onderzoeksdienst is niet bereikbaar. Er worden geen eerdere voorbeelden in de plaats getoond.",
  busy: "Er lopen op dit moment te veel onderzoeken. Probeer het over enkele minuten opnieuw.",
  rejected: "Deze vraag kon niet worden verwerkt. Stel een vraag van 3 tot 600 tekens.",
  not_found: "Het onderzoek is niet gevonden.",
  invalid_response: "De onderzoeksdienst gaf een antwoord dat niet aan de afspraken voldoet. Het is niet getoond.",
};

export const STEPS = [
  ["preparing", "Voorbereiden"],
  ["searching", "Bronnen zoeken"],
  ["fetching", "Publicaties ophalen"],
  ["comparing", "Versies vergelijken"],
  ["checking", "Bevindingen controleren"],
] as const;

export function isActive(run: RunStatus): boolean {
  return run.state === "queued" || run.state === "running";
}

/** What one line of a run list says about a run, in words. */
export function runStateText(run: RunStatus): string {
  if (run.state === "queued") return "In de wachtrij";
  if (run.state === "running") return run.cancel_requested ? "Bezig met stoppen" : run.phase_label;
  return OUTCOME[run.outcome ?? "cancelled"].title;
}

export function runTitle(scope: RunStatus["scope"]): string {
  if (scope.identifiers.length > 0) return scope.identifiers.join(", ");
  if (scope.keywords.length > 0) return `Trefwoorden: ${scope.keywords.join(", ")}`;
  return "Breed onderzoek zonder identifier";
}
