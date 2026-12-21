import { describe, expect, it } from "vitest";
import type { AffectedContainer, Finding } from "../api/types";
import { atLeast, withEnv } from "./env";
import { daysLeft, exceptionScope, highestVersion } from "./exceptions";
import { findingKey, fixable, isPriority, mergeFindings, promotionEnvs, todoFindings, uniqueWorkloads, versionsByTarget, workloadPath } from "./findings";
import { ordinal, pct, plural, relTime, shortDigest } from "./format";
import { inScope, parseScope, scopeKey, scopeLabel } from "./scope";
import { describeTokenScope, NO_SCOPE_TEXT, parseTokenScope, tokenRolesOf } from "./tokens";

const container = (namespace: string, name: string, over: Partial<AffectedContainer> = {}): AffectedContainer => ({
  cluster: "prod-1",
  namespace,
  kind: "Deployment",
  name,
  exposure: "none",
  container: "app",
  image: "acme/app:1",
  digest: "sha256:aa",
  ...over,
});

const finding = (over: Partial<Finding>): Finding =>
  ({
    vulnId: "CVE-2099-0001",
    severity: "High",
    kev: false,
    epss: null,
    package: { name: "openssl", version: "1.0", type: "deb", purl: "" },
    fixedIn: ["1.1"],
    fixTargets: {},
    unfixedVersions: [],
    exposure: "none",
    suspect: false,
    exception: null,
    promotion: [],
    workloads: [container("shop", "api")],
    ...over,
  }) as Finding;

describe("findings", () => {
  it("sorts like the API: exploited, severity, exposure, EPSS", () => {
    const ids = mergeFindings([
      finding({ vulnId: "low", severity: "Low" }),
      finding({ vulnId: "epss", epss: 0.9 }),
      finding({ vulnId: "internet", exposure: "internet" }),
      finding({ vulnId: "critical", severity: "Critical" }),
      finding({ vulnId: "kev", severity: "Medium", kev: true }),
      finding({ vulnId: "high" }),
      finding({ vulnId: "not linked", exposure: "internet", epss: 1, linked: false }),
      finding({ vulnId: "kev, not linked", severity: "Medium", kev: true, exposure: "internet", linked: false }),
    ]).map((f) => f.vulnId);
    expect(ids).toEqual(["kev", "kev, not linked", "critical", "internet", "epss", "high", "not linked", "low"]);
  });

  it("merges the same finding of two queries", () => {
    const twice = finding({});
    expect(todoFindings([twice], [twice], undefined)).toHaveLength(1);
    expect(todoFindings([finding({ package: { ...twice.package, name: "zlib" } }), twice])).toHaveLength(2);
  });

  it("never lists suspect and excepted findings to fix", () => {
    const excepted = finding({ exception: {} as Finding["exception"] });
    expect(todoFindings([excepted, finding({ suspect: true })])).toEqual([]);
    expect(isPriority(excepted)).toBe(false);
    expect(isPriority(finding({ kev: true, severity: "Low", fixedIn: [] }))).toBe(true);
    expect(isPriority(finding({ fixedIn: [] }))).toBe(false);
  });

  it("never lists to fix what the binaries do not link", () => {
    const linked = finding({ kev: true });
    const not = finding({ kev: true, linked: false });
    expect(todoFindings([not, linked])).toEqual([linked]);
    expect(isPriority(not)).toBe(false);
    expect(fixable([not, linked])).toEqual([linked]);
    // What does not say whether it is linked is to fix.
    expect(todoFindings([finding({ linked: undefined })])).toHaveLength(1);
    // Linked by some containers and not by others: two rows of a list.
    expect(findingKey(not)).not.toBe(findingKey(linked));
    expect(mergeFindings([not], [linked], [not])).toHaveLength(2);
  });

  it("groups the versions by the one to move to", () => {
    const f = finding({
      package: { name: "x", version: "1.5.0, 1.6.0, 2.0.0", type: "npm", purl: "" },
      fixTargets: { "1.5.0": "1.10.0", "1.6.0": "1.10.0" },
    });
    expect(versionsByTarget(f)).toEqual([
      [["1.5.0", "1.6.0"], "1.10.0"],
      [["2.0.0"], ""],
    ]);
  });

  it("counts a workload once, whatever its containers", () => {
    const f = finding({ workloads: [container("shop", "api"), container("shop", "api", { container: "proxy" }), container("ops", "api")] });
    expect(uniqueWorkloads(f).map((w) => w.namespace)).toEqual(["shop", "ops"]);
    expect(workloadPath({ cluster: "a/b", namespace: "n", kind: "Pod", name: "x y" })).toBe("/workloads/a%2Fb/n/Pod/x%20y");
    expect(promotionEnvs(finding({ promotion: ["test", "dev", "test"].map((env) => ({ env, cluster: "", image: "", digest: "" })) }))).toEqual(["test", "dev"]);
  });
});

describe("exceptions", () => {
  const f = finding({
    package: { name: "x", version: "1.9.0, 1.10.0, 2.0.0", type: "npm", purl: "" },
    workloads: [
      container("shop", "api", { versions: ["1.10.0", "1.9.0"] }),
      container("shop", "api", { container: "proxy", versions: ["1.9.0"] }),
      container("ops", "api", { versions: ["2.0.0"] }),
    ],
  });

  it("stops at the highest version among what it covers", () => {
    expect(highestVersion(f, {})).toBe("2.0.0");
    expect(highestVersion(f, { namespace: "shop" })).toBe("1.10.0"); // not "1.9.0": version order
    expect(highestVersion(f, { namespace: "shop", workload: "api", container: "proxy" })).toBe("1.9.0");
    expect(highestVersion(f, { namespace: "nowhere" })).toBe("");
  });

  it("says where it applies", () => {
    const scope = { namespace: "", workload: "", container: "", maxVersion: "" };
    expect(exceptionScope(scope)).toBe("All workloads");
    expect(exceptionScope({ ...scope, maxVersion: "1.5" })).toBe("All workloads, up to 1.5");
    expect(exceptionScope({ namespace: "shop", workload: "api", container: "proxy", maxVersion: "1.5" })).toBe("shop/api (proxy), up to 1.5");
  });

  it("rounds the days left up", () => {
    const now = Date.parse("2099-01-01T00:00:00Z");
    expect(daysLeft("2099-01-02T00:00:01Z", now)).toBe(2);
    expect(daysLeft("2098-12-31T00:00:00Z", now)).toBe(0);
  });
});

describe("scope", () => {
  it("reads the URL, without what is malformed", () => {
    const s = parseScope("shop, ops,shop,a/b,", "shop/api,nope,a/b/c", "none,internet,everything");
    expect(s).toEqual({ ns: ["ops", "shop"], wl: ["shop/api"], exp: ["internet", "none"] });
    expect(scopeKey(s)).toBe("ops,shop|shop/api|internet,none");
    expect(scopeLabel(s)).toBe("shop/api, internet-facing or not exposed");
  });

  it("combines the filters with AND", () => {
    const s = parseScope("shop", null, "internet");
    expect(inScope(s, container("shop", "api", { exposure: "internet" }))).toBe(true);
    expect(inScope(s, container("shop", "api"))).toBe(false);
    expect(inScope(s, container("ops", "api", { exposure: "internet" }))).toBe(false);
    expect(inScope(s, { namespace: "shop", name: "api" })).toBe(false);
  });

  it("keeps the other parameters of a link, and readable ones", () => {
    const scope = parseScope(null, "shop/api,shop/web", null);
    expect(withEnv("/vulns?q=a%26b&ns=old", "prod", scope)).toBe("/vulns?q=a%26b&env=prod&wl=shop/api,shop/web");
    expect(withEnv("/vulns?ns=kept", "test")).toBe("/vulns?ns=kept&env=test");
  });
});

describe("format", () => {
  it("formats numbers and dates", () => {
    const now = Date.parse("2099-01-10T00:00:00Z");
    expect(relTime("2099-01-09T23:59:58Z", now)).toBe("just now");
    expect(relTime("2099-01-09T22:00:00Z", now)).toBe("2h ago");
    expect(relTime("not a date", now)).toBe("—");
    expect(pct(0.0004)).toBe("0.04%");
    expect(pct(0.9421)).toBe("94.2%");
    expect(pct(null)).toBe("—");
    expect([1, 2, 3, 11, 94].map(ordinal)).toEqual(["1st", "2nd", "3rd", "11th", "94th"]);
    expect(plural(1, "row")).toBe("1 row");
    expect(plural(1200, "vulnerability", "vulnerabilities")).toBe("1,200 vulnerabilities");
    expect(shortDigest("sha256:0123456789abcdef")).toBe("0123456789ab");
  });
});

describe("access", () => {
  const access = (role: "none" | "summary" | "reader" | "fixer" | "editor") =>
    ({ role, restricted: false, tokens: true, tokensAdmin: false, exceptions: "" }) as const;

  it("orders the roles", () => {
    expect(atLeast(access("summary"), "reader")).toBe(false);
    expect(atLeast(access("reader"), "reader")).toBe(true);
    expect(atLeast(access("fixer"), "reader")).toBe(true);
    expect(atLeast(access("fixer"), "editor")).toBe(false);
    expect(atLeast(access("none"), "summary")).toBe(false);
  });

  it("gives a token the roles of its owner at most, and never editor", () => {
    expect(tokenRolesOf("editor")).toEqual(["summary", "reader", "fixer"]);
    expect(tokenRolesOf("fixer")).toEqual(["summary", "reader", "fixer"]);
    expect(tokenRolesOf("reader")).toEqual(["summary", "reader"]);
    expect(tokenRolesOf("summary")).toEqual(["summary"]);
    expect(tokenRolesOf("none")).toEqual([]);
  });

  it("reads the scope of a token as it is typed", () => {
    expect(parseTokenScope(NO_SCOPE_TEXT)).toBeUndefined();
    expect(parseTokenScope({ ...NO_SCOPE_TEXT, namespaces: " , " })).toBeUndefined();
    const scope = parseTokenScope({ envs: "prod", clusters: "", namespaces: "pay, pay-*  pay", workloads: "shop/checkout,\nshop/web" });
    expect(scope).toEqual({ envs: ["prod"], namespaces: ["pay", "pay-*"], workloads: ["shop/checkout", "shop/web"] });
    expect(describeTokenScope(scope)).toBe("envs prod · namespaces pay, pay-* · workloads shop/checkout, shop/web");
    expect(describeTokenScope(undefined)).toBe("");
  });
});
