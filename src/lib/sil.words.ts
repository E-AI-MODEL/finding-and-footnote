// One item of news in everyday words, for somebody who has to pass it on. Fixed sentences, filled with what the item already says: the
// kind of news and the values in its drawing. Nothing is looked up, added or weighed here.
import type { News } from "./sil.news";

export type Plain = { id: string; about: string; what: string | null; text: string; ask: string; sure: string };

const ATTACK: Record<string, string> = {
  "Used in attacks": "has been used in attacks", "Maybe used": "may already have been used in attacks",
  "Marked as attacked": "is marked as attacked", "Attack code exists": "has working attack code",
};
const FIX: Record<string, string> = {
  "Not enough": "The first fix for a weakness in it was not enough.", "It came back": "A weakness in it that was fixed before has come back.",
  "New problem": "The fix for a weakness in it brought a new one.",
};
const versionIn = (value: string | undefined, word: string) => new RegExp(`^(\\S+) ${word}$`).exec(value ?? "")?.[1] ?? null;

function told(n: News): string {
  const many = (n.records?.length ?? 1) > 1;
  const [first, second] = n.trail ?? [];
  switch (n.kind) {
    case "attacked": {
      const said = ATTACK[first?.value ?? ""];
      if (!said || !first) return "A record speaks about attacks on it.";
      const by = `according to ${first.name === "CVE record" ? "its CVE record" : first.name}`;
      return many ? `At least one of ${n.records?.length} weaknesses ${said}, ${by}.` : `A weakness in it ${said}, ${by}.`;
    }
    case "fresh": {
      const [, count, same] = /^(\d+) (in this product|from)/.exec(first?.value ?? "") ?? [];
      const before = count ? ` ${count === "1" ? "An earlier weakness" : "Earlier weaknesses"} ${same === "from" ? "of the same maker" : "in it"} ${count === "1" ? "was" : "were"} used in attacks.` : "";
      return `${many ? `It has ${n.records?.length} new critical weaknesses` : "It has a new critical weakness"} that somebody can try over the network without an account.${before}`;
    }
    case "withdrawn": return "An update that counted as the fix is still affected.";
    case "incomplete": return FIX[second?.value ?? ""] ?? "The version that fixed an earlier weakness is open to a later one.";
    case "now_affected": return "It was listed as not affected by a weakness. Now it is listed as affected.";
  }
}

/** What somebody can ask the team that runs the software. The fixed version is the one in the drawing, so it is never worked out here. */
function question(n: News): string {
  const last = n.trail?.at(-1);
  const fixed = last?.name.startsWith("Fixed") && last.state === "same" ? last.value : null;
  if (n.kind === "now_affected") return "Do we use it, and did we set this one aside before?";
  const old = n.trail?.map((r) => versionIn(r.value, "affected")).find(Boolean);
  if (old) return `Do we use it, and did we stop at ${old}?${fixed ? ` The fix is now in ${fixed}.` : ""}`;
  if (n.kind === "incomplete") return "Do we use it, and did we close this after the first fix?";
  if (fixed) return `Do we use it, and do we run the fixed version? The fix is in ${fixed}.`;
  return last?.value === "See each record" ? "Do we use one of these? Each record names its own fix." : "Do we use it? Ask the maker which version has the fix.";
}

/** The system that the news is limited to, such as " on Android". The title names it; leaving it out would make the news larger than it is. */
const systemOf = (n: News): string => / on (?:Android|iOS|Windows|macOS|Mac|Linux|ChromeOS)(?:(?:, | and )(?:Android|iOS|Windows|macOS|Mac|Linux|ChromeOS))*(?= to )/.exec(n.title)?.[0] ?? "";

/** How many voices stand behind it, as the item itself says: a list that only follows the first one is not named there as another place. */
function sureOf(n: News): string {
  if (n.kind === "fresh") return "Early warning";
  if (n.level === "alert" || n.level === "confirmed") return "Seen in a second place";
  const also = / It is also in (.+)\.$/.exec(n.said)?.[1];
  return also ? `Also in ${also}` : "One source so far";
}

/** What the product is, in the first sentence of the source that explains it. Without such a source there is nothing to say. */
function whatOf(n: News): string | null {
  if (!n.what || !n.about?.some((s) => s.of === "what")) return null;
  return /^.+?[.](?= [A-Z]|$)/.exec(n.what)?.[0] ?? n.what;
}

export function inPlain(n: News): Plain {
  const names = [...new Set((n.affected ?? []).map((a) => a.product))];
  const makers = [...new Set((n.affected ?? []).map((a) => a.maker))];
  const maker = makers.length === 1 ? makers[0] : null;
  const name = n.use ?? (names.length > 0 ? `${names.slice(0, 2).join(", ")}${names.length > 2 ? ` and ${names.length - 2} more` : ""}` : n.record);
  // A type number alone says little: the maker goes with it, unless the name already holds it.
  const about = maker && name !== n.record && !maker.toLowerCase().includes(name.toLowerCase()) && !name.toLowerCase().includes((maker.split(" ")[0] ?? "").toLowerCase()) ? `${name} (${maker})` : name;
  return { id: n.id, about: `${about}${systemOf(n)}`, what: whatOf(n), text: told(n), ask: question(n), sure: sureOf(n) };
}
