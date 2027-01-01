import { createFileRoute } from "@tanstack/react-router";

import { PageHero } from "@/components/sil/PageHero";
import { Remember } from "@/components/sil/Remember";

const ABOUT = "Say what you use, and news about it comes first. SIL can also look for news by itself.";
export const Route = createFileRoute("/remember")({
  head: () => ({ meta: [{ title: "Remember | SIL Explorer" }, { name: "description", content: ABOUT }, { name: "robots", content: "noindex" }] }),
  component: RememberPage,
});

function RememberPage() {
  return <div><PageHero title="Remember"><p>{ABOUT}</p></PageHero><div className="page-panels"><Remember /></div></div>;
}
