// The visitor's own version against what a record says. All of it happens on the device, with the rules of backend/sil_explorer/fixes.py.
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";

import { NewsView } from "@/components/sil/NewsView";
import { Remember } from "@/components/sil/Remember";
import { answerText, matchesIn, type Match } from "@/lib/sil.mine";
import type { News } from "@/lib/sil.news";
import { MAX_PACKAGES, readPackages } from "@/lib/sil.packages";
import { messageFor, NOTHING, remember, remembered, setSoftware, setVersion } from "@/lib/sil.remember";
import { findingToExport, findingToMarkdown } from "@/lib/sil.report";
import { findingSchema } from "@/lib/sil.schema";
import { needsMore, statusOf, type Affected } from "@/lib/sil.versions";
import raw from "./fixtures/news.json";
import rawCases from "./fixtures/versions.json";

vi.mock("@tanstack/react-router", () => ({ Link: ({ children }: { children: ReactNode }) => <a href="/trace">{children}</a>, useRouterState: () => false }));
const finding = findingSchema.parse(raw);
const first = finding.fixes?.[0];
if (!first) throw new Error("no news");
const state = z.enum(["affected", "unaffected", "unknown"]);
const cases = z.array(z.object({
  entry: z.object({ record: z.string(), maker: z.string().nullable(), product: z.string(), package: z.string().nullable(), registry: z.string().nullable(), clear: z.boolean(), default: state, rows: z.array(z.object({ from: z.string(), before: z.string().nullable(), last: z.string().nullable(), fixed: z.string().nullable(), status: state })) }),
  said: z.array(z.tuple([z.string(), state.nullable(), z.string().nullable(), z.boolean()])),
})).parse(rawCases);

const line = (change: Partial<Affected> = {}): Affected => ({ record: "CVE-2026-1", maker: "Apache Software Foundation", product: "Apache ActiveMQ", package: null, registry: null, clear: true, default: "unknown", rows: [{ from: "6.0.0", before: "6.2.6", last: null, fixed: null, status: "affected" }], ...change });
const item = (affected: Affected[], id = "f:1", names = affected.map((a) => `${a.maker ?? ""} ${a.product}`)): News => ({ ...first, id, names, affected, level: "single", title: `Title ${id}` });
const none = NOTHING.packages;
const ask = (n: News, name: string, version?: string): Match[] => matchesIn(n, { software: [{ name, on: true, ...(version ? { version } : {}) }], packages: none });
const answer = (n: News, name: string, version?: string) => ask(n, name, version).map((m) => m.answer);

beforeEach(() => { act(() => { window.localStorage.clear(); remember(NOTHING); }); });

describe("the rules for versions", () => {
  it("give the same answer as the engine side on real records", () => {
    let compared = 0;
    for (const { entry, said } of cases) for (const [version, status, end, itself] of said) {
      expect([entry.product, version, statusOf(entry, version)]).toEqual([entry.product, version, { status, end, itself: itself && end !== null }]);
      compared += 1;
    }
    expect(compared).toBeGreaterThan(1000);
  });
  it("ask for the whole number when a short one could be either", () => {
    expect(needsMore(line(), "6.2")).toBe(true);
    expect(needsMore(line(), "6.1")).toBe(false);
    expect(needsMore(line(), "6.2.0")).toBe(false);
    expect(needsMore(line(), "7")).toBe(false);
  });
});

describe("your version in the news", () => {
  it("repeats what the record says, with its number", () => {
    const n = item([line()]);
    const text = (version: string) => ask(n, "ActiveMQ", version).map(answerText);
    expect(text("6.2.3")).toEqual(["CVE-2026-1 lists 6.2.3 as affected. The first version without this problem is 6.2.6."]);
    expect(text("6.2.6")).toEqual(["CVE-2026-1 does not list 6.2.6 as affected."]);
    expect(text("6.2")).toEqual(["That depends on the rest of the number. Type all of it, such as 6.2.0."]);
    expect(text("7.4.2-h3")).toEqual(["The versions in CVE-2026-1 can’t be compared with 7.4.2-h3. Check what the maker says."]);
    expect(ask(item([line({ default: "unaffected" })]), "ActiveMQ", "6.2.6").map(answerText)).toEqual(["CVE-2026-1 says that 6.2.6 is not affected."]);
    expect(ask(item([line({ rows: [{ from: "0", before: null, last: "6.2.5", fixed: null, status: "affected" }] })]), "ActiveMQ", "6.2.5").map(answerText)).toEqual(["CVE-2026-1 lists 6.2.5 as affected. It names no fixed version after 6.2.5."]);
  });
  it("never calls a word such as safe", () => {
    for (const version of ["6.2.6", "7.0.0", "x"]) for (const m of ask(item([line()]), "ActiveMQ", version)) expect(answerText(m)).not.toMatch(/safe|secure|no risk/i);
  });
  it("one branch that is affected decides, and one that cannot be compared leaves it open", () => {
    const old = line({ rows: [{ from: "5.0.0", before: "5.19.4", last: null, fixed: null, status: "affected" }] });
    expect(answer(item([old, line()]), "ActiveMQ", "6.2.3")).toEqual(["affected"]);
    expect(answer(item([line({ clear: false, rows: [] }), line()]), "ActiveMQ", "6.2.3")).toEqual(["affected"]);
    expect(answer(item([line({ clear: false, rows: [] }), line()]), "ActiveMQ", "9.0.0")).toEqual(["unclear"]);
    expect(answer(item([line({ clear: false, rows: [] })]), "ActiveMQ")).toEqual(["unclear"]);
  });
  it("does not hold the version of a maker or a platform against a product of it", () => {
    const n = item([line({ product: "Apache Tomcat" })]);
    expect(answer(n, "Apache", "6.2.3")).toEqual(["wide"]);
    expect(answer(n, "Apache Tomcat", "6.2.3")).toEqual(["affected"]);
    const plugin = item([line({ maker: "mailerlite", product: "MailerLite" })], "f:1", ["mailerlite MailerLite WordPress"]);
    expect(ask(plugin, "WordPress", "6.2.3").map(answerText)).toEqual(["This news is about MailerLite. The version of WordPress does not answer that."]);
    expect(answer(item([line({ maker: "Zoom", product: "Zoom Client for Windows" })]), "Windows", "6.2.3")).toEqual(["wide"]);
    expect(answer(item([line({ maker: "Forgejo", product: "Forgejo" })]), "Forgejo", "6.2.3")).toEqual(["affected"]);
  });
  it("has nothing to say about files from before this was recorded", () => {
    expect(answer({ ...first, affected: undefined }, "Apache", "6.2.3")).toEqual(["wide"]);
  });
});

describe("the list with versions", () => {
  it("takes a version that is typed behind the name, and leaves names with a number alone", () => {
    setSoftware("ActiveMQ v6.2.3", true); setSoftware("Windows 11", true); setSoftware("google chrome 143.0.1", true);
    expect(remembered().software).toEqual([{ name: "ActiveMQ", on: true, version: "6.2.3" }, { name: "Windows 11", on: true }, { name: "google chrome", on: true, version: "143.0.1" }]);
    setSoftware("ActiveMQ", false);
    expect(remembered().software[0]).toEqual({ name: "ActiveMQ", on: false, version: "6.2.3" });
    setVersion("activemq", " v6.2.6 "); expect(remembered().software[0]?.version).toBe("6.2.6");
    setVersion("activemq", ""); expect(remembered().software[0]).toEqual({ name: "ActiveMQ", on: false });
  });
  it("keeps a list from before there were versions", async () => {
    window.localStorage.setItem("sil-remember", JSON.stringify({ software: [{ name: "Cisco", on: true }], every: 24, notify: false, tried: null, auto: null, seen: ["a"], fresh: null, unread: null }));
    vi.resetModules();
    const again = await import("@/lib/sil.remember");
    expect(again.remembered()).toMatchObject({ software: [{ name: "Cisco", on: true }], every: 24, seen: ["a"], packages: { file: "", list: [] } });
  });
  it("is in no report and no export", () => {
    setSoftware("ActiveMQ 6.9.87", true);
    remember({ packages: { file: "secret-lock.json", list: [{ name: "zebra-pack", version: "1.0.0", from: "npm" }] } });
    for (const text of [findingToMarkdown(finding), JSON.stringify(findingToExport(finding))]) expect(text).not.toMatch(/6\.9\.87|secret-lock|zebra-pack/);
  });
  it("says in the notification that your version is listed", () => {
    const fresh = [item([line({ product: "Apache Tomcat" })], "f:1"), item([line()], "f:2")];
    expect(messageFor(fresh, { software: [{ name: "Apache", on: true }, { name: "ActiveMQ", on: true, version: "6.2.3" }], packages: none })).toEqual({ title: "Your version is listed as affected", body: "Title f:2 And 1 more." });
    expect(messageFor(fresh, { software: [{ name: "ActiveMQ", on: true, version: "6.2.6" }], packages: none })?.title).toBe("New about your software");
  });
});

describe("the card", () => {
  it("asks for the version where it matters and answers at once", () => {
    setSoftware("ActiveMQ", true);
    render(<NewsView finding={{ fixes: [item([line()])] }} />);
    fireEvent.change(screen.getByLabelText("Which version do you run? It stays on your device."), { target: { value: "6.2" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    fireEvent.change(screen.getByLabelText("The whole number"), { target: { value: "6.2.3" } });
    fireEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(screen.getByText("You use ActiveMQ 6.2.3")).toBeTruthy();
    expect(screen.getByText("CVE-2026-1 lists 6.2.3 as affected. The first version without this problem is 6.2.6.")).toBeTruthy();
    expect(screen.getByText(/One lists the version that you run as affected\./)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Change the version" }));
    expect(screen.getByLabelText("Which version do you run? It stays on your device.")).toBeTruthy();
  });
  it("puts your version first and other versions last", () => {
    setSoftware("ActiveMQ 6.2.3", true); setSoftware("Cisco", true);
    render(<NewsView finding={{ fixes: [item([line({ rows: [{ from: "5.0.0", before: "5.19.4", last: null, fixed: null, status: "affected" }] })], "f:1"), item([line({ maker: "Cisco", product: "Cisco IOS" })], "f:2"), item([line()], "f:3")] }} />);
    const mine = screen.getByRole("region", { name: "About your software" });
    expect(within(mine).getAllByRole("heading", { level: 3 }).map((h) => h.textContent)).toEqual(["Title f:3", "Title f:2", "Title f:1"]);
  });
  it("lets somebody with WordPress add the plugin itself, below, and asks for its version there", () => {
    setSoftware("WordPress", true);
    render(<NewsView finding={{ fixes: [{ ...item([line({ maker: "mailerlite", product: "MailerLite" })], "f:1", ["mailerlite MailerLite WordPress"]), use: "MailerLite" }] }} />);
    expect(screen.getByText("You use WordPress")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /^I use this ?: MailerLite$/ }));
    expect(screen.getByText("You use MailerLite")).toBeTruthy();
    expect(screen.getByLabelText("Which version do you run? It stays on your device.")).toBeTruthy();
  });
  it("shows the number of packages in Remember, and takes them away again", () => {
    remember({ packages: { file: "package-lock.json", list: [{ name: "ws", version: "8.1.0", from: "npm" }] } });
    render(<Remember />);
    expect(screen.getByText("1 packages")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Remove", hidden: true }));
    expect(remembered().packages.list).toEqual([]);
  });
});

const names = (body: string, file: string) => readPackages(body, file)?.list.map((p) => `${p.name} ${p.version ?? "-"} ${p.from ?? "-"}`);

describe("a list of packages", () => {
  it("reads the usual files", () => {
    expect(names(JSON.stringify({ lockfileVersion: 3, packages: { "": { version: "1.0.0" }, "node_modules/ws": { version: "8.1.0" }, "node_modules/a/node_modules/@x/y": { version: "2.0.0" } } }), "package-lock.json")).toEqual(["ws 8.1.0 npm", "@x/y 2.0.0 npm"]);
    expect(names(JSON.stringify({ dependencies: { ws: "^8.1.0", left: "1.2.3" } }), "package.json")).toEqual(["ws - npm", "left 1.2.3 npm"]);
    expect(names("# all\nrequests==2.28.0  # why\nflask>=2.0\nuvicorn[standard]==0.30.1 ; python_version > '3.8'\n-r other.txt\n", "requirements.txt")).toEqual(["requests 2.28.0 pypi", "flask - pypi", "uvicorn 0.30.1 pypi"]);
    expect(names('[[package]]\nname = "serde"\nversion = "1.0.200"\n', "Cargo.lock")).toEqual(["serde 1.0.200 cargo"]);
    expect(names("module example.org/me\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n)\n", "go.mod")).toEqual(["github.com/gin-gonic/gin 1.9.0 go"]);
    expect(names(JSON.stringify({ packages: [{ name: "symfony/http-kernel", version: "v6.4.1" }] }), "composer.lock")).toEqual(["symfony/http-kernel 6.4.1 composer"]);
    expect(names(JSON.stringify({ bomFormat: "CycloneDX", components: [{ group: "org.apache.activemq", name: "activemq-broker", version: "6.2.3", purl: "pkg:maven/org.apache.activemq/activemq-broker@6.2.3" }] }), "bom.json")).toEqual(["org.apache.activemq:activemq-broker 6.2.3 maven"]);
    expect(names(JSON.stringify({ spdxVersion: "SPDX-2.3", packages: [{ name: "ws", versionInfo: "8.1.0", externalRefs: [{ referenceLocator: "pkg:npm/ws@8.1.0" }] }] }), "sbom.json")).toEqual(["ws 8.1.0 npm"]);
    expect(names("ws 8.1.0\nlodash, 4.17.20\n", "mine.txt")).toEqual(["ws 8.1.0 -", "lodash 4.17.20 -"]);
  });
  it("says no to anything else, and stops at a limit", () => {
    for (const body of ["", "{", "[1,2]", "{}", "This is a letter, and not a list at all."]) expect(readPackages(body, "x")).toBeNull();
    const big = readPackages(Array.from({ length: MAX_PACKAGES + 5 }, (_, k) => `p${k} 1.0.${k}`).join("\n"), "x.txt");
    expect([big?.list.length, big?.total]).toEqual([MAX_PACKAGES, MAX_PACKAGES + 5]);
  });
  it("needs the whole name and the same registry", () => {
    const n = item([line({ maker: "ws", product: "ws", package: "ws", registry: "npm", rows: [{ from: "8.0.0", before: "8.1.5", last: null, fixed: null, status: "affected" }] })]);
    const found = (name: string, from: string | null) => matchesIn(n, { software: [], packages: { file: "x", list: [{ name, version: "8.1.0", from }] } }).map((m) => m.answer);
    expect(found("ws", "npm")).toEqual(["affected"]);
    expect(found("ws", null)).toEqual(["affected"]);
    expect(found("ws", "pypi")).toEqual([]);
    expect(found("ws-stream", "npm")).toEqual([]);
    const grid = item([line({ maker: "kartik-v", product: "yii2-grid" })]);
    expect(matchesIn(grid, { software: [], packages: { file: "x", list: [{ name: "kartik-v/yii2-grid", version: "6.2.3", from: "composer" }] } }).map(answerText)).toEqual(["CVE-2026-1 lists 6.2.3 as affected. The first version without this problem is 6.2.6."]);
  });
});
