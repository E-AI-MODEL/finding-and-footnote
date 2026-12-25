import { Link } from "@tanstack/react-router";
import { PUBLICATIONS_INTRO, publicationsText, publicationTitle, publicationWhy } from "@/lib/sil.publications";
import type { Finding } from "@/lib/sil.schema";
import { Panel } from "./PageHero";

/** What was new in the CVE list, how much of it was read, and which publications were looked at further. */
export function PublicationsView({ finding }: { finding: Pick<Finding, "publications"> }) {
  const p = finding.publications;
  if (!p) return null;
  return (
    <Panel id="publications" title="New in the CVE list" aside={`${p.read_records} of ${p.listed_records} read`}>
      <p className="text-sm leading-relaxed">{publicationsText(p)}</p>
      {p.followed.length > 0 && <>
        <h3 className="mt-4 text-sm font-semibold">Looked at further</h3>
        <ul className="mt-2 space-y-3">
          {p.followed.map((row) => (
            <li key={`${row.author}|${row.lead}`} className="border-t pt-3">
              <p className="font-medium leading-snug break-words">{publicationTitle(row)}</p>
              {row.products.length > 0 && <p className="mt-1 text-sm text-muted-foreground break-words">{row.products.join(", ")}</p>}
              <p className="mt-1 text-sm leading-relaxed">{publicationWhy(row)}</p>
              {row.address && <p className="mt-1 text-xs break-all text-muted-foreground">Address the author gives: {row.address}</p>}
              <Link to="/trace" search={{ q: row.lead }} className="mt-1 inline-flex min-h-11 items-center text-sm font-medium text-brand underline underline-offset-4">Follow {row.lead}</Link>
            </li>
          ))}
        </ul>
      </>}
      <p className="mt-3 text-xs leading-relaxed text-muted-foreground">{PUBLICATIONS_INTRO}</p>
    </Panel>
  );
}
