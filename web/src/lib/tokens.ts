import type { Role, TokenRole, TokenScope } from "../api/types";

/** What a token does, from the least. */
export const TOKEN_ROLES: { role: TokenRole; label: string; hint: string }[] = [
  { role: "summary", label: "Numbers only", hint: "The numbers of each environment, nothing of what they are made of" },
  { role: "reader", label: "Reads", hint: "What runs, its vulnerabilities and the work to do" },
  { role: "fixer", label: "Reads and reserves", hint: "Besides reading, it tells the others that it works on a fix task" },
];

/** The roles that somebody can give to a token: never more than their own, never editor. */
export function tokenRolesOf(role: Role): TokenRole[] {
  const order: Role[] = ["none", "summary", "reader", "fixer", "editor"];
  return TOKEN_ROLES.map((r) => r.role).filter((r) => order.indexOf(r) <= order.indexOf(role));
}

export const SCOPE_DIMENSIONS = [
  { key: "envs", label: "Environments", placeholder: "prod" },
  { key: "clusters", label: "Clusters", placeholder: "prod-1, prod-eu-*" },
  { key: "namespaces", label: "Namespaces", placeholder: "pay, pay-*" },
  { key: "workloads", label: "Workloads", placeholder: "shop/checkout" },
] as const;

export type ScopeText = Record<(typeof SCOPE_DIMENSIONS)[number]["key"], string>;

export const NO_SCOPE_TEXT: ScopeText = { envs: "", clusters: "", namespaces: "", workloads: "" };

/** The scope that was typed: names separated by commas or spaces. undefined when it names nothing. */
export function parseTokenScope(text: ScopeText): TokenScope | undefined {
  const scope: TokenScope = {};
  for (const { key } of SCOPE_DIMENSIONS) {
    const names = [...new Set(text[key].split(/[\s,]+/).filter(Boolean))];
    if (names.length) scope[key] = names;
  }
  return Object.keys(scope).length ? scope : undefined;
}

/** "envs prod · namespaces pay, pay-*", "" for a token that is not limited. */
export function describeTokenScope(scope: TokenScope | undefined): string {
  if (!scope) return "";
  return SCOPE_DIMENSIONS.filter(({ key }) => scope[key]?.length)
    .map(({ key }) => `${key} ${scope[key]!.join(", ")}`)
    .join(" · ");
}
