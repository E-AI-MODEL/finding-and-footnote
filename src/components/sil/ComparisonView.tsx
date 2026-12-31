import { ClaimLoss, FullValue } from "./AuditDetails";
import { Link } from "@tanstack/react-router";
import { ChevronDown, ExternalLink } from "lucide-react";
import { useState } from "react";

import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { copyText } from "@/lib/sil.actions";
import { comparisonCard } from "@/lib/sil.cards";
import { changeAge, diffParts, findIdentifiers, formatMoment, panelLabel, wordDiff, type DiffPart } from "@/lib/sil.format";
import { readable, type Readable } from "@/lib/sil.readable";
import { originText, relationText, resultText } from "@/lib/sil.report";
import type { Comparison, Evidence, Panel } from "@/lib/sil.schema";
import { staleText } from "@/lib/sil.stale";
import { fieldLabel, isDigest, referenceChanges, referenceLinks } from "@/lib/sil.summary";

import { TakeCard } from "./TakeCard";

const MARK = "rounded-sm bg-brand-soft px-0.5 font-semibold text-foreground underline decoration-signal decoration-2 underline-offset-2";
const toggle = "cursor-pointer text-[13px] font-medium underline underline-offset-2";

export function ResultBadge({ comparison }: { comparison: Comparison }) {
  const r = resultText(comparison);
  const strong = r.sign === "≠" || r.sign === "Δ";
  return (
    <span className={`inline-flex h-7 shrink-0 items-center gap-1.5 rounded-lg border px-2.5 text-xs font-semibold whitespace-nowrap ${strong ? "border-signal text-signal" : "border-input bg-secondary"}`}>
      {r.text}
    </span>
  );
}

/** A record ID you can act on: copy it or start a new query on it. */
export function RecordChip({ record }: { record: string }) {
  const researchable = findIdentifiers(record).used.length > 0;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger className="press inline-flex h-7 cursor-pointer items-center gap-1 rounded-lg border border-input bg-card pr-1.5 pl-2.5 font-mono text-xs font-medium hover:bg-accent">
        {record}
        <ChevronDown className="size-3" aria-hidden="true" />
        <span className="sr-only">: actions</span>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="min-w-56 rounded-2xl p-1.5">
        <DropdownMenuItem className="h-10 rounded-xl px-3" onSelect={() => void copyText(record, `${record} copied`)}>
          Copy {record}
        </DropdownMenuItem>
        {researchable && (
          <DropdownMenuItem asChild className="h-10 rounded-xl px-3">
            <Link to="/trace" search={{ q: record }}>
              New query on this ID
            </Link>
          </DropdownMenuItem>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

const MANY = 5;

/** Version data a source publishes as code, shown as ranges; the source's own text is one tap away. */
function ReadableValue({ data, raw }: { data: Readable; raw: string }) {
  const [all, setAll] = useState(false);
  const [source, setSource] = useState(false);
  const rows = all ? data.rows : data.rows.slice(0, MANY);
  return (
    <div>
      {source ? (
        <p className="font-mono text-xs leading-relaxed break-words">{raw}</p>
      ) : (
        <ul className="space-y-1.5">
          {rows.map((row, i) => (
            <li key={`${row.title}-${String(i)}`} className="text-[13px] leading-relaxed">
              {row.title && <span className="block font-medium">{row.title}</span>}
              {row.lines.map((line) => (
                <span key={line} className="block font-mono text-muted-foreground">
                  {line}
                </span>
              ))}
            </li>
          ))}
        </ul>
      )}
      {data.cut && !source && (all || data.rows.length <= MANY) && <p className="mt-2 text-[13px] text-muted-foreground">The source lists more than fits here. Open the source for the full list.</p>}
      <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
        {!source && data.rows.length > MANY && (
          <button type="button" onClick={() => setAll(!all)} aria-expanded={all} className={toggle}>
            {all ? "Show fewer" : `Show all ${data.rows.length}`}
          </button>
        )}
        <button type="button" onClick={() => setSource(!source)} aria-pressed={source} className={toggle}>
          {source ? "Readable" : "Raw JSON"}
        </button>
      </div>
    </div>
  );
}

/** Reference links as a list, collapsed after five. */
function LinkList({ items, cut }: { items: readonly string[]; cut: boolean }) {
  const [all, setAll] = useState(false);
  const list = all ? items : items.slice(0, MANY);
  return (
    <div>
      <ul className="space-y-1">
        {list.map((item) => (
          <li key={item} className="text-[13px] leading-snug break-all">
            {item.startsWith("https://") ? (
              <a href={item} target="_blank" rel="noopener noreferrer" className="underline underline-offset-2">
                {item}
              </a>
            ) : (
              item
            )}
          </li>
        ))}
      </ul>
      {cut && (all || items.length <= MANY) && <p className="mt-1.5 text-[13px] text-muted-foreground">The list was cut off here. Open the source for the rest.</p>}
      {items.length > MANY && (
        <button type="button" onClick={() => setAll(!all)} aria-expanded={all} className={`mt-1.5 ${toggle}`}>
          {all ? "Show fewer" : `Show all ${items.length} references`}
        </button>
      )}
    </div>
  );
}

const CONTEXT = 90;

/** A long text diff reduced to the changed passages, each with a little of the text around it. */
function excerpt(parts: readonly DiffPart[]): DiffPart[] {
  return parts.map((part, i) => {
    if (part.kind !== "same" || part.text.length <= CONTEXT * 2 + 20) return part;
    const head = i === 0 ? "" : part.text.slice(0, CONTEXT);
    const tail = i === parts.length - 1 ? "" : part.text.slice(-CONTEXT);
    return { kind: "same", text: `${head} … ${tail}` };
  });
}

/** What changed in a text between two versions: removed words struck through, added words underlined. */
function TextDiff({ before, after }: { before: string; after: string }) {
  const [full, setFull] = useState(false);
  const parts = wordDiff(before, after);
  const shown = full ? parts : excerpt(parts);
  const long = parts.some((part) => part.kind === "same" && part.text.length > CONTEXT * 2 + 20);
  return (
    <div>
      <p className="text-sm leading-relaxed break-words whitespace-pre-wrap">
        {shown.map((part, i) =>
          part.kind === "same" ? (
            <span key={`${String(i)}-same`}>{part.text}</span>
          ) : part.kind === "removed" ? (
            <del key={`${String(i)}-del`} className="rounded-sm bg-secondary px-0.5 text-muted-foreground decoration-foreground/60">
              {part.text}
            </del>
          ) : (
            <ins key={`${String(i)}-ins`} className={`${MARK} no-underline`}>
              {part.text}
            </ins>
          ),
        )}
      </p>
      <p className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
        <span>
          <del className="rounded-sm bg-secondary px-0.5">removed</del> <ins className={`${MARK} no-underline`}>added</ins>
        </span>
        {long && (
          <button type="button" onClick={() => setFull(!full)} aria-expanded={full} className={toggle}>
            {full ? "Show changed passages only" : "Show full text"}
          </button>
        )}
      </p>
    </div>
  );
}

function LongText({ text }: { text: string }) {
  const [open, setOpen] = useState(false);
  const long = text.length > 320;
  return (
    <div>
      <p className="text-sm leading-relaxed break-words whitespace-pre-wrap">{long && !open ? `${text.slice(0, 320)}…` : text}</p>
      {long && (
        <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className={`mt-1.5 ${toggle}`}>
          {open ? "Show less" : "Show full text"}
        </button>
      )}
    </div>
  );
}

const DATE = /^\d{4}-\d{2}-\d{2}$/;

function Value({ panel, other, mark, field }: { panel: Panel; other: Panel | undefined; mark: boolean; field: string }) {
  if (!panel.value_present || panel.value === "null") return <p className="text-sm text-muted-foreground italic">{panel.value_present ? "No value" : "Not present"}</p>;
  if (field === "details_sha") {
    return isDigest(panel.value) ? <p className="text-sm text-muted-foreground">Text not readable from the capture. Its checksum is under audit proof.</p> : <LongText text={panel.value} />;
  }
  if (field === "references") {
    const links = referenceLinks(panel.value);
    if (links) return <LinkList items={links.items} cut={links.cut} />;
    if (isDigest(panel.value)) return <p className="text-sm text-muted-foreground">Reference list not readable from the capture. Open the source for the links.</p>;
  }
  const data = readable(panel.value, panel.channel);
  if (data) return <ReadableValue data={data} raw={panel.value} />;
  if (panel.value.length > 220) return <LongText text={panel.value} />;
  const shown = DATE.test(panel.value) ? (formatMoment(panel.value) ?? panel.value) : panel.value;
  let body = <>{shown}</>;
  if (mark && other && other.value.length <= 220 && other.value_present && !DATE.test(panel.value)) {
    const parts = diffParts(panel.value, other.value);
    // Values that share little are marked whole: "true" against "false" is one difference, not "tru".
    const shared = parts.head.length + parts.tail.length;
    if (parts.midA && shared < panel.value.length / 2) body = <mark className={MARK}>{panel.value}</mark>;
    else if (parts.midA)
      body = (
        <>
          {parts.head}
          <mark className={MARK}>{parts.midA}</mark>
          {parts.tail}
        </>
      );
  } else if (mark && other) {
    body = <mark className={MARK}>{shown}</mark>;
  }
  return <p className="font-mono text-sm leading-relaxed break-words">{body}</p>;
}

function Proof({ panel, evidence }: { panel: Panel; evidence: Evidence | undefined }) {
  const rows: [string, string | null][] = [
    ["Published", panel.published_at],
    ["Version timestamp", panel.effective_at],
    ["Retrieved", panel.observed_at],
    ["Fixed commit", evidence ? (evidence.commit ?? "not available for this source") : null],
    ["Checksum (SHA-256)", evidence?.sha256 ?? null],
    ["Recorded value", evidence && evidence.recorded_value !== panel.value ? evidence.recorded_value : null],
  ];
  return (
    <dl className="mt-2.5 space-y-1 border-t pt-2.5 text-xs">
      {rows.map(([name, value]) =>
        value ? (
          <div key={name}>
            <dt className="text-muted-foreground">{name}</dt>
            <dd className="font-mono break-all">{value}</dd>
          </div>
        ) : null,
      )}
    </dl>
  );
}

type SideProps = { panel: Panel; label: string; other: Panel | undefined; mark: boolean; field: string; number: string | undefined; proof: boolean; evidence: Evidence | undefined; onEvidence: (ref: string) => void; hideValue?: boolean };

function Side({ panel, label, other, mark, field, number, proof, evidence, onEvidence, hideValue = false }: SideProps) {
  const version = formatMoment(panel.effective_at);
  return (
    <div className="flex min-w-0 flex-col rounded-xl border bg-background p-3">
      <p className="text-[11px] font-semibold tracking-wide text-muted-foreground uppercase">{label}</p>
      <p className="text-[13px] font-medium">{panel.publisher}</p>
      {!hideValue && (
        <div className="mt-2 flex-1">
          <Value panel={panel} other={other} mark={mark} field={field} />
          <FullValue evidence={evidence} />
        </div>
      )}
      <p className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
        <span>{version ? `Version of ${version}` : "No version date"}</span>
        {panel.evidence_ref && number && (
          <button type="button" onClick={() => onEvidence(panel.evidence_ref ?? "")} className="cursor-pointer font-medium text-foreground underline underline-offset-2">
            {number}
            <span className="sr-only"> evidence for the value at {panel.publisher}</span>
          </button>
        )}
        <a href={panel.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 underline underline-offset-2">
          Source
          <ExternalLink className="size-3" aria-hidden="true" />
          <span className="sr-only"> {panel.publisher}, opens in a new window</span>
        </a>
      </p>
      {hideValue && <FullValue evidence={evidence} />}
      {proof && <Proof panel={panel} evidence={evidence} />}
    </div>
  );
}

type Props = { at: string | null; comparison: Comparison; numbers: Map<string, string>; evidence: Map<string, Evidence>; proof: boolean; onEvidence: (ref: string) => void };

/** One comparison as a compact side-by-side diff. Audit details appear on every row at once, with the global switch. */
export function ComparisonView({ at, comparison: c, numbers, evidence, proof, onEvidence }: Props) {
  const [a, b] = [c.panels[0], c.panels.at(-1)];
  const mark = c.result === "changed" || c.result === "different";
  const revision = c.kind === "revision";
  const texts = c.field === "details_sha" && revision && a && b && a !== b && !isDigest(a.value) && !isDigest(b.value) && a.value_present && b.value_present;
  const refs = c.field === "references" && revision && a && b ? referenceChanges(a.value, b.value) : null;
  const stale = staleText(c);
  const merged = Boolean(texts) || refs !== null;
  const wide = c.panels.some((p) => p.value.length > 48) || c.panels.length > 2;
  const cols = proof ? "grid-cols-1 sm:grid-cols-2" : merged || !wide ? "grid-cols-2" : c.panels.length === 3 ? "grid-cols-1 md:grid-cols-3" : "grid-cols-1 md:grid-cols-2";
  const age = changeAge(c);
  const notes = [c.timing, age ? `${age}.` : null, ...c.notes].filter((note): note is string => Boolean(note));
  return (
    <article id={c.id} className="scroll-mt-36 rounded-2xl border bg-card p-3 sm:p-4" aria-labelledby={`${c.id}-title`}>
      <ClaimLoss comparison={c} />
      <header className="grid grid-cols-[minmax(0,1fr)_auto] items-start gap-x-3 gap-y-1.5">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
          <h3 id={`${c.id}-title`} className="text-[15px] leading-snug font-semibold">
            {fieldLabel(c.field, c.field_label)}
          </h3>
          <RecordChip record={c.record} />
        </div>
        <ResultBadge comparison={c} />
      </header>
      <p className="mt-1.5 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-muted-foreground">
        {relationText(c)}
        {c.relation.directed && c.relation.documentation && (
          <a href={c.relation.documentation} target="_blank" rel="noopener noreferrer" className="underline underline-offset-2">
            documentation
            <span className="sr-only"> of this relation, opens in a new window</span>
          </a>
        )}
        {!c.relevant && <span>· outside the query</span>}
      </p>
      {stale && <p className="mt-2 text-sm font-semibold text-signal">{stale}</p>}
      {texts && a && b && (
        <div className="mt-3 rounded-xl border bg-background p-3">
          <p className="mb-1.5 text-[11px] font-semibold tracking-wide text-muted-foreground uppercase">What changed in the text</p>
          <TextDiff before={a.value} after={b.value} />
        </div>
      )}
      {refs && (
        <div className="mt-3 grid gap-2 rounded-xl border bg-background p-3 sm:grid-cols-2">
          {[
            ["Added", refs.added],
            ["Removed", refs.removed],
          ].map(([name, list]) => (
            <div key={String(name)}>
              <p className="mb-1 text-[11px] font-semibold tracking-wide text-muted-foreground uppercase">
                {String(name)} ({Array.isArray(list) ? list.length : 0})
              </p>
              {Array.isArray(list) && list.length > 0 ? <LinkList items={list} cut={false} /> : <p className="text-[13px] text-muted-foreground">None</p>}
            </div>
          ))}
        </div>
      )}
      <div className={`mt-3 grid gap-2 ${cols}`}>
        {c.panels.map((panel, i) => (
          <Side
            key={`${panel.role}-${panel.publisher}`}
            panel={panel}
            label={panelLabel(c.kind, panel.role, i, panel.channel)}
            other={c.panels.length === 2 ? c.panels[1 - i] : undefined}
            mark={mark}
            field={c.field}
            number={panel.evidence_ref ? numbers.get(panel.evidence_ref) : undefined}
            proof={proof}
            evidence={panel.evidence_ref ? evidence.get(panel.evidence_ref) : undefined}
            onEvidence={onEvidence}
            hideValue={merged}
          />
        ))}
      </div>
      {c.origin && (
        <p className="mt-3 rounded-xl border bg-background p-3 text-[13px] leading-relaxed">
          <span className="font-semibold">Possible origin: </span>{originText(c.origin)}{" "}
          <a href={c.origin.url} target="_blank" rel="noopener noreferrer" className="underline underline-offset-2">Open the change<span className="sr-only"> (opens in a new window)</span></a>
        </p>
      )}
      {notes.length > 0 && (
        <ul className="mt-2.5 space-y-1 text-xs leading-relaxed text-muted-foreground">
          {notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}
      {at && <TakeCard card={() => comparisonCard(c, at)} name={`${fieldLabel(c.field, c.field_label)} of ${c.record}`} className="justify-end" />}
    </article>
  );
}
