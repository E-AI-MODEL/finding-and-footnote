const CVE = /^CVE-\d{4}-\d{4,}$/;
const patterns: Record<string, RegExp> = {
  "www.cisa.gov": /^\/sites\/default\/files\/feeds\/known_exploited_vulnerabilities\.json$/,
  "api.msrc.microsoft.com": /^\/sug\/v2\.0\/en-US\/vulnerability\/CVE-\d{4}-\d{4,}$/,
  "access.redhat.com": /^\/hydra\/rest\/securitydata\/cve\/CVE-\d{4}-\d{4,}\.json$/,
  "ubuntu.com": /^\/security\/cves\/CVE-\d{4}-\d{4,}\.json$/,
  "ftp.suse.com": /^\/pub\/projects\/security\/csaf-vex\/\d{4}\/cve-\d{4}-\d{4,}\.json$/,
  "gitlab.com": /^\/exploit-database\/exploitdb\/-\/raw\/main\/files_exploits\.csv$/,
};
export const metadataPath = "/rapid7/metasploit-framework/master/db/modules_metadata_base.json";
export const metadataLimit = (host: string, path: string) =>
  (host === "raw.githubusercontent.com" && path === metadataPath || host === "gitlab.com" && path === "/exploit-database/exploitdb/-/raw/main/files_exploits.csv") ? 16 * 1024 * 1024 : 6 * 1024 * 1024;
export const proxiedHosts = new Set([...Object.keys(patterns), "euvdservices.enisa.europa.eu"]);

export function planSourceRequest(host: string, path: string, query: string): string | null {
  if (host === "raw.githubusercontent.com" && path === metadataPath && !query) return "https://" + host + path;
  if (host === "euvdservices.enisa.europa.eu") {
    const p = new URLSearchParams(query);
    const cve = p.get("text") ?? "";
    if (path !== "/api/search" || !CVE.test(cve) || p.get("page") !== "0" || p.get("size") !== "10" || [...p].length !== 3) return null;
    return "https://euvdservices.enisa.europa.eu/api/search?" + new URLSearchParams({ text: cve, page: "0", size: "10" });
  }
  if (!Object.hasOwn(patterns, host) || !patterns[host]?.test(path) || query) return null;
  return "https://" + host + path;
}
