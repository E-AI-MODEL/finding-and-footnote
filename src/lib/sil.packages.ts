// Reads a list of packages that the visitor opens. The file stays on the device; only names and exact versions are kept.
import { z } from "zod";

import type { Package } from "./sil.mine";

export const MAX_PACKAGES = 3000;
export const MAX_FILE = 20 * 1024 * 1024;
const NAME = 200;
const VERSION = 60;

const text = z.string();
const npmLock = z.object({ packages: z.record(text, z.looseObject({ version: text.optional(), name: text.optional() })).optional(), dependencies: z.record(text, z.looseObject({ version: text.optional() })).optional() });
const npmFile = z.object({ dependencies: z.record(text, text).optional(), devDependencies: z.record(text, text).optional() });
const composer = z.object({ packages: z.array(z.looseObject({ name: text, version: text.optional() })), "packages-dev": z.array(z.looseObject({ name: text, version: text.optional() })).optional() });
const cyclone = z.object({ bomFormat: z.literal("CycloneDX"), components: z.array(z.looseObject({ name: text, group: text.optional(), version: text.optional(), purl: text.optional() })) });
const spdx = z.object({ spdxVersion: text, packages: z.array(z.looseObject({ name: text, versionInfo: text.optional(), externalRefs: z.array(z.looseObject({ referenceLocator: text })).optional() })) });

const EXACT = /^=?\s*v?\d[\w.+-]*$/;
const KIND: Record<string, string> = { npm: "npm", pypi: "pypi", maven: "maven", composer: "composer", cargo: "cargo", golang: "go", gem: "gem", nuget: "nuget" };
const fromPurl = (purl: string | undefined) => KIND[/^pkg:([a-z]+)\//.exec(purl ?? "")?.[1] ?? ""] ?? null;

/** A range such as ^1.2.0 is a wish and not what runs, so it gives no version. */
const row = (name: string, version: string | undefined, from: string | null): Package => ({ name, version: version && EXACT.test(version.trim()) ? version.trim().replace(/^=?\s*v?/, "") : null, from });

function fromJson(value: unknown): Package[] | null {
  const sbom = cyclone.safeParse(value);
  if (sbom.success) return sbom.data.components.map((c) => { const from = fromPurl(c.purl); return row(c.group ? `${c.group}${from === "maven" ? ":" : "/"}${c.name}` : c.name, c.version, from); });
  const other = spdx.safeParse(value);
  if (other.success) return other.data.packages.map((p) => row(p.name, p.versionInfo, fromPurl(p.externalRefs?.find((r) => r.referenceLocator.startsWith("pkg:"))?.referenceLocator)));
  const php = composer.safeParse(value);
  if (php.success) return [...php.data.packages, ...(php.data["packages-dev"] ?? [])].map((p) => row(p.name, p.version, "composer"));
  const lock = npmLock.safeParse(value);
  if (lock.success && lock.data.packages) return Object.entries(lock.data.packages).flatMap(([path, p]) => (path ? [row(p.name ?? path.split("node_modules/").at(-1) ?? path, p.version, "npm")] : []));
  const file = npmFile.safeParse(value);
  if (file.success) return Object.entries({ ...file.data.devDependencies, ...file.data.dependencies }).map(([name, version]) => row(name, version, "npm"));
  if (lock.success) return Object.entries(lock.data.dependencies ?? {}).map(([name, p]) => row(name, p.version, "npm"));
  return null;
}

function fromLines(body: string, file: string): Package[] {
  if (/^\[\[package\]\]/m.test(body)) return [...body.matchAll(/^\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"/gm)].map((m) => row(m[1] ?? "", m[2], /cargo/i.test(file) ? "cargo" : /poetry|uv|pdm/i.test(file) ? "pypi" : null));
  if (/^module \S+/m.test(body) && /go\.mod$/i.test(file)) return [...body.matchAll(/^\s*(?:require\s+)?([\w.-]+\.[a-z]+\/\S+)\s+(v\d\S*)/gm)].map((m) => row(m[1] ?? "", m[2], "go"));
  const from = /requirements|constraints/i.test(file) ? "pypi" : null;
  return body.split(/\r?\n/).flatMap((line) => {
    const m = /^\s*([A-Za-z0-9@][\w.@/:+-]*?)(?:\[[^\]]*\])?\s*(?:(===?|[<>~!^]=?|=)\s*([^\s;,#]+).*|[\s,;:]\s*v?(\d[\w.+-]*)\s*|\s*(?:[;#].*)?)$/.exec(line);
    return m?.[1] ? [row(m[1], m[4] ?? (m[2]?.startsWith("=") ? m[3] : undefined), from)] : [];
  });
}

/** The packages in this file, or null when it is not a list that can be read. `total` counts them all; at most MAX_PACKAGES are kept. */
export function readPackages(body: string, file: string): { list: Package[]; total: number } | null {
  let found: Package[] | null;
  if (/^\s*[{[]/.test(body) && !/^\[\[/m.test(body)) {
    try {
      found = fromJson(JSON.parse(body));
    } catch {
      return null;
    }
  } else found = fromLines(body, file);
  const seen = new Map((found ?? []).filter((p) => p.name.length > 0 && p.name.length <= NAME && (p.version?.length ?? 0) <= VERSION).map((p) => [`${p.name}\n${p.version ?? ""}`, p]));
  return seen.size === 0 ? null : { list: [...seen.values()].slice(0, MAX_PACKAGES), total: seen.size };
}
