// The functions of this app, in one order and with one name each. The menu, the home page and the explanation all use this list.
export const FUNCTIONS = [
  { to: "/nuggets", label: "Nuggets", detail: "Security news in everyday words, with a digest to pass on", group: "What is new" },
  { to: "/inquiry", label: "Discovery", detail: "Search deeper: what changed, and what is still open", group: "What is new" },
  { to: "/trace", label: "Signal Trace", detail: "Follow one CVE from source to source", group: "Check something yourself" },
  { to: "/agent-trace", label: "Agent Trace", detail: "See whether an AI agent followed a rule", group: "Check something yourself" },
] as const;

export const FEED = { to: "/feed", label: "Your feed", detail: "What came in, and the cards you kept", group: "Yours" } as const;
export const SAVED = { to: "/results", label: "Saved results", detail: "Open, export or import a report", group: "Yours" } as const;
export const GROUPS = ["What is new", "Check something yourself", "Yours"] as const;
