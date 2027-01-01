// The places of this app, in one order and with one name each. The bar, the menu, the home page and the explanation all use this list.
export const FUNCTIONS = [
  { to: "/inquiry", label: "Discovery", detail: "Changes across security sources", group: "Discovery" },
  { to: "/nuggets", label: "Nuggets", detail: "Recent attacks and changes to fixes", group: "Nuggets" },
  { to: "/trace", label: "Signal Trace", detail: "One vulnerability across its sources", group: "Trace" },
  { to: "/agent-trace", label: "Agent Trace", detail: "Agent activity in public projects or your log", group: "Trace" },
] as const;

export const FEED = { to: "/feed", label: "Your feed", detail: "Latest findings and kept cards", group: "Yours" } as const;
export const SAVED = { to: "/results", label: "Saved results", detail: "Saved searches and reports", group: "Yours" } as const;
export const REMEMBER = { to: "/remember", label: "Remember", detail: "Software and versions you use", group: "Yours" } as const;

/** The five places of the bar. Trace and Yours lead to what stands below them. `holds` are the pages that belong to a place. */
export const TABS = [
  { to: "/", label: "Home", holds: ["/"] },
  { to: "/inquiry", label: "Discovery", holds: ["/inquiry"] },
  { to: "/nuggets", label: "Nuggets", holds: ["/nuggets"] },
  { to: "/trace", label: "Trace", holds: ["/trace", "/agent-trace", "/result"] },
  { to: "/yours", label: "Yours", holds: ["/yours", "/feed", "/results", "/remember"] },
] as const;
