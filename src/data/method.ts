// How Project SIL works its way to news: the strategy, in one list for the home page (the short line) and the explanation (both lines).
export const METHOD = [
  ["Follow the handover", "A vulnerability passes from its maker to the CVE list, NVD, CISA, GitHub and the Linux distributions. News stands where one of them has something that the next one has not taken over.",
    "So the same fact is held against every source that should have it, date by date."],
  ["Look twice at a fix", "A fix is a claim that can change. Later records are read for versions that turn out to be affected after all.",
    "On 23 December 2026 Chrome 158.0.8127.107 went from fixed to affected in this way."],
  ["Count voices", "OSV.dev imports advisories from GitHub, so when those two agree, that is one voice. An item says how many voices stand behind it.",
    "When only one source reports an attack, the card says “one source so far”."],
  ["Show the disagreement", "Two sources contradict each other? Both stay visible, with name and date, and the card says which record it follows.",
    "The rules stand below, under “When sources disagree”."],
  ["Follow the gap", "What is missing becomes a question for another source. Open questions travel along to your next Discovery.",
    "A question stays a question until a source answers it."],
] as const;
