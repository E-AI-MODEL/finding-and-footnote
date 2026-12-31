// The functions of this app, in one order and with one name each. The menu, the home page and the explanation all use this list.
export const FUNCTIONS = [
  { to: "/inquiry", label: "Discovery", detail: "See what changed this week, and what is still unclear", group: "Research" },
  { to: "/nuggets", label: "Nuggets", detail: "The latest security news, ready to share with your team", group: "Research" },
  { to: "/trace", label: "Signal Trace", detail: "Look up one product or vulnerability", group: "Trace" },
  { to: "/agent-trace", label: "Agent Trace", detail: "See what an AI agent did, step by step", group: "Trace" },
] as const;

export const FEED = { to: "/feed", label: "Your feed", detail: "What came in, and the cards you kept", group: "Yours" } as const;
export const SAVED = { to: "/results", label: "Saved results", detail: "Open, export or import a report", group: "Yours" } as const;
export const GROUPS = ["Research", "Trace", "Yours"] as const;