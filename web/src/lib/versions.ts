import type { Finding } from "../api/types";

const tokens = (v: string) => v.replace(/^(v|go)(?=\d)/i, "").match(/\d+|[A-Za-z]+/g) ?? [];

/** Loose version order (semver, Go, apk -rN, Debian revisions...): enough to pick a fix. */
export function cmpVersion(a: string, b: string): number {
  const x = tokens(a);
  const y = tokens(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const n = /^\d/.test(x[i]) && /^\d/.test(y[i]) ? Number(x[i]) - Number(y[i]) : x[i].localeCompare(y[i]);
    if (n) return n;
  }
  return x.length - y.length;
}

type Fixes = Pick<Finding, "package" | "fixedIn" | "fixTargets">;

/**
 * The versions to move to, one per release line in use (the API picks, for each
 * installed version, the lowest fix above it). Falls back to every listed fix
 * when none is above what runs.
 */
export function fixTargets(f: Fixes): string[] {
  const out = [...new Set(Object.values(f.fixTargets))];
  return (out.length ? out : [...f.fixedIn]).sort(cmpVersion);
}

/**
 * The installed versions by where they go: [["1.5.0", "1.6.0"], "1.10.0"], and
 * [["2.0.0"], ""] for those without a fix above them. In version order.
 */
export function versionsByTarget(f: Fixes): [string[], string][] {
  const out = new Map<string, string[]>();
  for (const v of f.package.version.split(", ")) {
    const t = f.fixTargets[v] ?? "";
    out.set(t, [...(out.get(t) ?? []), v]);
  }
  return [...out].map(([target, versions]) => [versions, target]);
}
