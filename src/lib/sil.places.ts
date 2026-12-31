// The functions of this app, in one order and with one name each. The menu, the home page and the explanation all use this list.
export const FUNCTIONS = [
  { to: "/inquiry", label: "Discovery", detail: "Search deeper: what changed, and what is still open", group: "Research" },
  { to: "/nuggets", label: "Nuggets", detail: "Security news in everyday words, with a digest to pass on", group: "Research" },
  { to: "/trace", label: "Signal Trace", detail: "Follow a CVE or product from source to source", group: "Trace" },
  { to: "/agent-trace", label: "Agent Trace", detail: "Check agent actions against rules, logs and public records", group: "Trace" },
] as const;

export const FEED = { to: "/feed", label: "Your feed", detail: "What came in, and the cards you kept", group: "Yours" } as const;
export const SAVED = { to: "/results", label: "Saved results", detail: "Open, export or import a report", group: "Yours" } as const;
export const GROUPS = ["Research", "Trace", "Yours"] as const;