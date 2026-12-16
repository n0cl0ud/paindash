import type { Exception, Finding, FindingSource, VexJustification } from "../api/types";

const DAY = 86_400_000;

/** "Identified from: …" */
export const SOURCE_LABEL: Record<FindingSource, string> = {
  os: "OS package database",
  "build-info": "Go build info (binary metadata)",
  manifest: "language manifest",
  heuristic: "heuristic (version pattern in a binary)",
  unknown: "unknown",
};

export const JUSTIFICATION_LABEL: Record<VexJustification, string> = {
  component_not_present: "Component not present",
  vulnerable_code_not_present: "Vulnerable code not present",
  vulnerable_code_not_in_execute_path: "Vulnerable code not in execute path",
  vulnerable_code_cannot_be_controlled_by_adversary: "Vulnerable code cannot be controlled by an adversary",
  inline_mitigations_already_exist: "Inline mitigations already exist",
};

/**
 * Where an exception applies: "All workloads", "checkout", "checkout/checkout-api",
 * "checkout/checkout-api (proxy), up to 1.5.0".
 */
export function exceptionScope(e: Pick<Exception, "namespace" | "workload" | "container" | "maxVersion">): string {
  let where = "All workloads";
  if (e.namespace) where = e.workload ? `${e.namespace}/${e.workload}` : e.namespace;
  if (e.container) where += ` (${e.container})`;
  return e.maxVersion ? `${where}, up to ${e.maxVersion}` : where;
}

/**
 * The highest version of the package among the containers that an exception
 * would cover. f.package.version is in version order.
 */
export function highestVersion(
  f: Pick<Finding, "package" | "workloads">,
  reach: { namespace?: string; workload?: string; container?: string },
): string {
  const installed = new Set(
    f.workloads
      .filter(
        (w) =>
          (!reach.namespace || w.namespace === reach.namespace) &&
          (!reach.workload || w.name === reach.workload) &&
          (!reach.container || w.container === reach.container),
      )
      .flatMap((w) => w.versions ?? []),
  );
  return f.package.version.split(", ").filter((v) => installed.has(v)).at(-1) ?? "";
}

/** Whole days left before `iso`, rounded up (0 once past). */
export function daysLeft(iso: string, now = Date.now()): number {
  return Math.max(0, Math.ceil((Date.parse(iso) - now) / DAY));
}

/** Local "YYYY-MM-DD" for a date input, `days` from today. */
export function dateInput(days: number, from = new Date()): string {
  const d = new Date(from.getFullYear(), from.getMonth(), from.getDate() + days);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}
