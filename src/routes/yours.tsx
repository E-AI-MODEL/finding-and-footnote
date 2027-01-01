import { useQuery } from "@tanstack/react-query";
import { createFileRoute, Link } from "@tanstack/react-router";
import { ChevronRight } from "lucide-react";

import { PageHero } from "@/components/sil/PageHero";
import { rememberText } from "@/components/sil/Remember";
import { useFeed } from "@/lib/sil.feed";
import { inquiryStatus, readInquiryLog } from "@/lib/sil.inquiry";
import { useRuns } from "@/lib/sil.latest";
import { FEED, REMEMBER, SAVED } from "@/lib/sil.places";
import { useRemembered } from "@/lib/sil.remember";

const ABOUT = "Everything of yours, kept on this device only.";
export const Route = createFileRoute("/yours")({
  head: () => ({ meta: [{ title: "Yours | SIL Explorer" }, { name: "description", content: ABOUT }, { name: "robots", content: "noindex" }] }),
  component: Yours,
});

const Row = ({ title, text }: { title: string; text: string }) => <><span className="min-w-0"><span className="block font-semibold">{title}</span><span className="block text-sm break-words text-muted-foreground">{text}</span></span><ChevronRight className="size-5 shrink-0 text-(--dossier-red)" aria-hidden="true" /></>;

const some = (n: number, one: string, more: string) => `${n} ${n === 1 ? one : more}`;

function Yours() {
  const feed = useFeed();
  const runs = useRuns();
  const log = useQuery({ queryKey: ["inquiry-log"], queryFn: readInquiryLog });
  const open = (log.data?.entries ?? []).filter((e) => inquiryStatus(e) === "open").length;
  const unread = feed.filter((i) => i.unread).length, kept = feed.filter((i) => i.kept).length;
  return (
    <div>
      <PageHero title="Yours"><p>{ABOUT}</p></PageHero>
      <div className="page-panels">
        <ul className="panel sil-item-list">
          <li><Link to="/inquiry" search={{ view: "questions" }} className="sil-item-row"><Row title="Open questions" text={open > 0 ? `${some(open, "question", "questions")} that Discovery left open` : "Discovery asks them"} /></Link></li>
          <li><Link to={FEED.to} className="sil-item-row"><Row title={FEED.label} text={unread > 0 ? `${unread} new, ${kept} kept` : kept > 0 ? `${kept} kept` : FEED.detail} /></Link></li>
          <li><Link to={SAVED.to} className="sil-item-row"><Row title={SAVED.label} text={runs.length > 0 ? some(runs.length, "result on this device", "results on this device") : SAVED.detail} /></Link></li>
          <li><Link to={REMEMBER.to} className="sil-item-row"><Row title={REMEMBER.label} text={rememberText(useRemembered())} /></Link></li>
        </ul>
      </div>
    </div>
  );
}
