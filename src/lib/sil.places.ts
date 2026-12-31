// The functions of this app, in one order and with one name each. The menu, the home page and the explanation all use this list.
export const FUNCTIONS = [
  { to: "/inquiry", label: "Discovery", detail: "Changes across security sources", group: "Research" },
  { to: "/nuggets", label: "Nuggets", detail: "Recent attacks and changes to fixes", group: "Research" },
  { to: "/trace", label: "Signal Trace", detail: "One vulnerability across its sources", group: "Trace" },
  { to: "/agent-trace", label: "Agent Trace", detail: "Agent activity in public projects or your log", group: "Trace" },
] as const;

export const FEED = { to: "/feed", label: "Your feed", detail: "Latest findings and kept cards", group: "Yours" } as const;
export const SAVED = { to: "/results", label: "Saved results", detail: "Saved searches and reports", group: "Yours" } as const;
export const GROUPS = ["Research", "Trace", "Yours"] as const;