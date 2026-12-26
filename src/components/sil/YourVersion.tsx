import { ArrowRight, Check, CircleAlert } from "lucide-react";
import { useId, useState, type FormEvent } from "react";

import { answerText, type Match } from "@/lib/sil.mine";
import { setVersion } from "@/lib/sil.remember";

/** Asks for the version once, on the card where it matters. It stays on this device. */
function AskVersion({ m, again }: { m: Match; again: boolean }) {
  const id = useId();
  const [typed, setTyped] = useState("");
  function check(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (typed.trim()) setVersion(m.name, typed);
  }
  return (
    <form onSubmit={check} className="mt-1.5">
      <label htmlFor={id} className="text-sm text-muted-foreground">{again ? "The whole number" : "Which version do you run? It stays on your device."}</label>
      <div className="sil-front-input mt-1 bg-card">
        <input id={id} value={typed} onChange={(event) => setTyped(event.target.value)} maxLength={60} autoComplete="off" autoCorrect="off" autoCapitalize="none" spellCheck={false} enterKeyHint="done" placeholder={again ? `${m.version}.0` : "1.2.3"} />
        <button type="submit" disabled={!typed.trim()}>Check <ArrowRight size={15} aria-hidden="true" /></button>
      </div>
    </form>
  );
}

/** What this news means for the software that the visitor switched on: which name fits, and what the record says about their version. */
export function YourVersion({ matches }: { matches: Match[] }) {
  return (
    <ul className="mt-3 space-y-3 border-t pt-3 text-[15px]">
      {matches.map((m) => {
        const hit = m.answer === "affected";
        const text = m.answer === "wide" && m.version === null ? "" : answerText(m);
        return (
          <li key={`${m.name} ${m.version} ${m.packed}`}>
            <p className="flex items-start gap-2 font-semibold">
              {hit ? <CircleAlert className="mt-0.5 size-[18px] shrink-0 text-[var(--dossier-red)]" aria-hidden="true" /> : <Check className="mt-0.5 size-[18px] shrink-0 text-brand" aria-hidden="true" />}
              <span className="min-w-0 break-words">{m.packed ? "In your list: " : "You use "}{m.name}{m.version && ` ${m.version}`}</span>
            </p>
            {text && <p className={`mt-0.5 pl-[26px] leading-relaxed break-words ${hit ? "font-medium text-[var(--dossier-red)]" : ""}`}>{text}</p>}
            {!m.packed && m.version !== null && m.answer !== "digits" && m.answer !== "wide" && <button type="button" onClick={() => setVersion(m.name, "")} className="ml-[26px] inline-flex min-h-11 cursor-pointer items-center text-sm font-medium underline underline-offset-4">Change the version</button>}
            {!m.packed && (m.answer === "ask" || m.answer === "digits") && <AskVersion m={m} again={m.answer === "digits"} />}
          </li>
        );
      })}
    </ul>
  );
}
