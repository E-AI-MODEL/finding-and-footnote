// Decides which GitHub requests the app is willing to make with the owner's GitHub connection.
// The connection can also see the owner's private repositories, so only the fixed, public request
// shapes the research engine uses are let through. Anything else is refused.

// The second group holds the public agent documentation of WATCH in backend/sil_explorer/agent_docs.py.
export const FIXED_REPOS = [
  "github/advisory-database", "cisagov/kev-data", "CVEProject/cvelistV5",
  "openai/openai-agents-python", "anthropics/claude-code", "google-gemini/gemini-cli", "xai-org/grok-build",
  "MicrosoftDocs/entra-docs", "github/docs", "mistralai/mistral-vibe", "modelcontextprotocol/modelcontextprotocol",
  // Only the dates of the versions of a public check (CHECK_REPO in backend/sil_explorer/receivers.py).
  "projectdiscovery/nuclei-templates",
];
const REPO = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9_.-]{1,100}$/;
const VALUE_MAX = 300;

type Rule = { match: RegExp; keys: string[]; search?: boolean; /** Always confirm that the repository is public, also for one on the fixed list. */ checkRepo?: boolean };

const RULES: Rule[] = [
  { match: /^\/advisories$/, keys: ["cve_id", "ghsa_id", "affects", "ecosystem", "type", "sort", "direction", "updated", "published", "modified", "per_page"] },
  { match: /^\/advisories\/GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/, keys: [] },
  { match: /^\/repos\/([^/]+\/[^/]+)\/commits$/, keys: ["path", "since", "until", "per_page", "page"] },
  { match: /^\/repos\/([^/]+\/[^/]+)\/commits\/[0-9a-f]{40}$/, keys: ["per_page", "page"] },
  // What Agent Trace reads of a repository that the visitor names. Every such repository is confirmed public first.
  { match: /^\/repos\/([^/]+\/[^/]+)\/pulls$/, keys: ["state", "sort", "direction", "per_page"], checkRepo: true },
  { match: /^\/repos\/([^/]+\/[^/]+)\/pulls\/\d{1,9}(\/(commits|reviews))?$/, keys: ["per_page"], checkRepo: true },
  { match: /^\/repos\/([^/]+\/[^/]+)\/commits\/[0-9a-f]{40}\/check-runs$/, keys: ["per_page"], checkRepo: true },
  // What agents do in it: the list of its files, and whether a workflow ran. Never its logs, artifacts or settings.
  { match: /^\/repos\/([^/]+\/[^/]+)\/git\/trees\/[0-9a-f]{40}$/, keys: ["recursive"], checkRepo: true },
  { match: /^\/repos\/([^/]+\/[^/]+)\/actions\/workflows\/[A-Za-z0-9_.-]{1,90}\.ya?ml\/runs$/, keys: ["per_page", "created"], checkRepo: true },
  // The list of issues also holds GitHub's record of the app that opened a pull request.
  { match: /^\/repos\/([^/]+\/[^/]+)\/issues$/, keys: ["state", "sort", "direction", "per_page"], checkRepo: true },
  { match: /^\/repos\/([^/]+\/[^/]+)\/issues\/\d{1,9}$/, keys: [], checkRepo: true },
  { match: /^\/repos\/([^/]+\/[^/]+)\/issues\/\d{1,9}\/comments$/, keys: ["per_page"], checkRepo: true },
  { match: /^\/search\/(issues|commits|repositories)$/, keys: ["q", "per_page", "sort"], search: true },
];

export type GithubPlan = {
  /** Path and query to request from GitHub. */
  target: string;
  /** A repository that must be confirmed public before the request is made. */
  mustBePublic: string | null;
};

function plainValue(value: string): boolean {
  if (value.length === 0 || value.length > VALUE_MAX) return false;
  for (const char of value) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 32 || code === 127) return false;
  }
  return true;
}

/** Returns what to ask GitHub for, or null when the request is not one the engine makes. */
export function planGithubRequest(raw: string): GithubPlan | null {
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.length > 1200 || raw.includes("#")) return null;
  let url: URL;
  try {
    url = new URL(raw, "https://api.github.com");
  } catch {
    return null;
  }
  if (url.origin !== "https://api.github.com" || url.pathname.includes("..") || url.pathname.includes("%")) return null;
  for (const rule of RULES) {
    const found = rule.match.exec(url.pathname);
    if (!found) continue;
    const repo = url.pathname.startsWith("/repos/") ? (found[1] ?? "") : "";
    if (url.pathname.startsWith("/repos/")) {
      if (!REPO.test(repo)) return null;
    }
    const query = new URLSearchParams();
    const seen = new Set<string>();
    for (const [key, value] of url.searchParams) {
      if (!rule.keys.includes(key) || seen.has(key) || !plainValue(value)) return null;
      seen.add(key);
      // Searches run as the owner's account, so they are limited to public repositories.
      query.set(key, rule.search && key === "q" ? `${value} is:public` : value);
    }
    if (rule.search && !seen.has("q")) return null;
    const text = query.toString();
    return { target: url.pathname + (text ? `?${text}` : ""), mustBePublic: repo && (rule.checkRepo || !FIXED_REPOS.includes(repo)) ? repo : null };
  }
  return null;
}
