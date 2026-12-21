import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router";
import { api, ApiError, holdReload, queries } from "../api/client";
import type { ApiToken, ClientRequest, NewApiToken, TokenRole } from "../api/types";
import { ConfirmAction } from "../components/ConfirmAction";
import { COPY_BLOCKED, CopyButton, useCopy } from "../components/CopyButton";
import { Icon } from "../components/Icon";
import { Card, EmptyState, ErrorState, SkeletonRows } from "../components/States";
import { Toggle } from "../components/Toggle";
import { cx } from "../lib/cx";
import { useEnv } from "../lib/env";
import { absDate, day, relTime, useNow } from "../lib/format";
import {
  describeTokenScope,
  NO_SCOPE_TEXT,
  parseTokenScope,
  SCOPE_DIMENSIONS,
  TOKEN_ROLES,
  tokenRolesOf,
  type ScopeText,
} from "../lib/tokens";

const DAYS = [7, 30, 90];

const message = (e: unknown) => (e instanceof ApiError ? e.detail || e.message : "The server cannot be reached.");

function Lifetime({ days, onChange }: { days: number; onChange: (d: number) => void }) {
  return (
    <div className="inline-flex rounded-lg border border-line bg-page p-0.5 text-sm" role="group" aria-label="Lifetime">
      {DAYS.map((d) => (
        <button
          key={d}
          type="button"
          aria-pressed={days === d}
          onClick={() => onChange(d)}
          className={cx("rounded-md px-3 py-0.5 font-medium", days === d ? "bg-ink text-page" : "text-ink-2 hover:text-ink")}
        >
          {d} days
        </button>
      ))}
    </div>
  );
}

/** The only time the text of a token is shown. */
function Created({ token, onDone }: { token: NewApiToken; onDone: () => void }) {
  const ref = useRef<HTMLElement>(null);
  const { state, copy } = useCopy(ref);
  useEffect(holdReload, []);
  return (
    <section className="rounded-lg border border-good/40 bg-good/10 p-4" aria-live="polite">
      <h2 className="flex items-center gap-2 text-sm font-semibold text-good-text">
        <Icon name="check" /> Token “{token.name}” created. Copy it now: it will not be shown again.
      </h2>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <code ref={ref} className="rounded-lg border border-line bg-page px-3 py-1.5 font-mono text-sm break-all text-ink">
          {token.token}
        </code>
        <CopyButton state={state} label="Copy token" onClick={() => void copy(token.token)} />
        <button type="button" onClick={onDone} className="text-sm font-medium text-ink-2 hover:text-ink">
          Done
        </button>
      </div>
      {state === "failed" && <p className="mt-2 text-sm text-ink-2">{COPY_BLOCKED}</p>}
    </section>
  );
}

/** The most that the token does: never more than its owner, whose roles these are. */
function RoleChoice({ role, onChange }: { role: TokenRole; onChange: (r: TokenRole) => void }) {
  const allowed = tokenRolesOf(useEnv().access.role);
  return (
    <div className="inline-flex rounded-lg border border-line bg-page p-0.5 text-sm" role="group" aria-label="What it does">
      {TOKEN_ROLES.filter((r) => allowed.includes(r.role)).map((r) => (
        <button
          key={r.role}
          type="button"
          title={r.hint}
          aria-pressed={role === r.role}
          onClick={() => onChange(r.role)}
          className={cx("rounded-md px-3 py-0.5 font-medium", role === r.role ? "bg-ink text-page" : "text-ink-2 hover:text-ink")}
        >
          {r.label}
        </button>
      ))}
    </div>
  );
}

/** What the token is limited to, among what its owner reads. */
function ScopeFields({ value, onChange }: { value: ScopeText; onChange: (v: ScopeText) => void }) {
  const id = useId();
  const limited = parseTokenScope(value) !== undefined;
  return (
    <details className="w-full text-sm" open={limited || undefined}>
      <summary className="cursor-pointer text-ink-2 hover:text-ink">
        Limit it to a part of what you read{limited && <span className="ml-1.5 text-xs font-medium text-accent">limited</span>}
      </summary>
      <div className="mt-2 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {SCOPE_DIMENSIONS.map((d) => (
          <div key={d.key}>
            <label htmlFor={`${id}-${d.key}`} className="mb-1 block text-xs font-medium text-muted">
              {d.label}
            </label>
            <input
              id={`${id}-${d.key}`}
              value={value[d.key]}
              onChange={(e) => onChange({ ...value, [d.key]: e.target.value })}
              placeholder={d.placeholder}
              autoComplete="off"
              spellCheck={false}
              className="w-full rounded-lg border border-line bg-page px-2.5 py-1.5 font-mono text-xs text-ink placeholder:text-muted focus:border-accent-fill focus:outline-none"
            />
          </div>
        ))}
      </div>
      <p className="mt-2 text-xs text-muted">
        Names separated by commas, with * for any run of characters; a workload is namespace/name. An empty field limits
        nothing. The token never reads more than you do.
      </p>
    </details>
  );
}

function NewToken({ onCreated }: { onCreated: (t: NewApiToken) => void }) {
  const id = useId();
  const allowed = tokenRolesOf(useEnv().access.role);
  const [name, setName] = useState("");
  const [days, setDays] = useState(30);
  const [role, setRole] = useState<TokenRole>(allowed.includes("reader") ? "reader" : "summary");
  const [scope, setScope] = useState(NO_SCOPE_TEXT);
  const create = useMutation({
    mutationFn: () => api.createToken(name.trim(), days, role, parseTokenScope(scope)),
    onSuccess: (t) => {
      setName("");
      setScope(NO_SCOPE_TEXT);
      onCreated(t);
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (name.trim()) create.mutate();
  };
  return (
    <form onSubmit={submit} className="flex flex-wrap items-end gap-3 rounded-lg border border-line bg-surface p-4">
      <div className="min-w-0 flex-1 basis-56">
        <label htmlFor={id} className="mb-1 block text-xs font-medium text-muted">
          What it is for
        </label>
        <input
          id={id}
          value={name}
          maxLength={100}
          onChange={(e) => setName(e.target.value)}
          placeholder="CI of acme/checkout"
          className="w-full rounded-lg border border-line bg-page px-2.5 py-1.5 text-sm text-ink placeholder:text-muted focus:border-accent-fill focus:outline-none"
        />
      </div>
      <Lifetime days={days} onChange={setDays} />
      <RoleChoice role={role} onChange={setRole} />
      <button
        type="submit"
        disabled={!name.trim() || create.isPending}
        className="rounded-lg bg-ink px-3 py-1.5 text-sm font-semibold text-page hover:opacity-90 disabled:opacity-40"
      >
        {create.isPending ? "Creating…" : "Create a token"}
      </button>
      <ScopeFields value={scope} onChange={setScope} />
      {create.isError && (
        <p role="alert" className="w-full text-sm text-bad-text">
          {message(create.error)}
        </p>
      )}
    </form>
  );
}

/** A client on this computer asks for a token (paindash-agent login). */
function Connect({ request, onCancel }: { request: ClientRequest; onCancel: () => void }) {
  const user = useQuery(queries.meta()).data?.user;
  const allowed = tokenRolesOf(useEnv().access.role);
  const [days, setDays] = useState(30);
  // What it asks for, as far as its owner can give it.
  const [role, setRole] = useState<TokenRole>(
    request.claims && allowed.includes("fixer") ? "fixer" : allowed.includes("reader") ? "reader" : "summary",
  );
  const [scope, setScope] = useState(NO_SCOPE_TEXT);
  const allow = useMutation({
    mutationFn: () => api.authorizeToken(request, days, role, parseTokenScope(scope)),
    onSuccess: (r) => window.location.assign(r.redirect),
  });
  return (
    <section className="rounded-lg border border-accent/50 bg-accent-fill/10 p-4">
      <h2 className="flex items-center gap-2 text-base font-semibold text-ink">
        <Icon name="terminal" className="size-5 text-accent" /> Connect {request.name}?
      </h2>
      <p className="mt-1 max-w-2xl text-sm text-ink-2">
        A program on this computer asks to read paindash in your name{user?.email ? ` (${user.email})` : ""}: what runs, its
        vulnerabilities, and the work to do. Reserving a fix task tells the others that it works on it: it can change nothing
        else, and you can revoke it here at any time. Refuse if you did not just start it.
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <Lifetime days={days} onChange={setDays} />
        <RoleChoice role={role} onChange={setRole} />
        <button
          type="button"
          disabled={allow.isPending || allow.isSuccess}
          onClick={() => allow.mutate()}
          className="rounded-lg bg-ink px-3 py-1.5 text-sm font-semibold text-page hover:opacity-90 disabled:opacity-40"
        >
          Allow
        </button>
        <button type="button" onClick={onCancel} className="text-sm font-medium text-ink-2 hover:text-ink">
          Refuse
        </button>
      </div>
      <div className="mt-3">
        <ScopeFields value={scope} onChange={setScope} />
      </div>
      {allow.isError && (
        <p role="alert" className="mt-2 text-sm text-bad-text">
          {message(allow.error)}
        </p>
      )}
    </section>
  );
}

function Row({ t, now, owner }: { t: ApiToken; now: number; owner: boolean }) {
  const qc = useQueryClient();
  const expired = Date.parse(t.expiresAt) <= now;
  const dim = expired && "opacity-60";
  return (
    <tr className="border-b border-line last:border-0">
      <td className={cx("px-4 py-2.5 font-medium text-ink", dim)}>
        {t.name}
        <span className="block text-xs font-normal text-muted">
          {TOKEN_ROLES.find((r) => r.role === t.role)?.label.toLowerCase() ?? t.role}
          {t.scope && <span className="font-mono"> · {describeTokenScope(t.scope)}</span>}
        </span>
      </td>
      {owner && <td className={cx("px-4 py-2.5 text-ink-2", dim)}>{t.owner}</td>}
      <td className={cx("px-4 py-2.5 whitespace-nowrap text-ink-2", dim)} title={absDate(t.createdAt)}>
        {relTime(t.createdAt, now)}
      </td>
      <td className={cx("px-4 py-2.5 whitespace-nowrap text-ink-2", dim)} title={t.lastUsedAt ? absDate(t.lastUsedAt) : undefined}>
        {t.lastUsedAt ? relTime(t.lastUsedAt, now) : "never"}
      </td>
      <td className="px-4 py-2.5 whitespace-nowrap text-ink-2" title={absDate(t.expiresAt)}>
        {expired ? <span className="text-muted">expired</span> : day(t.expiresAt)}
      </td>
      <td className="px-4 py-2.5 text-right">
        <ConfirmAction
          label={expired ? "Remove" : "Revoke"}
          confirm={expired ? "Confirm" : "Confirm revoke"}
          pending="Revoking…"
          title="What uses it stops working at once"
          action={() => api.revokeToken(t.id)}
          onDone={() => void qc.invalidateQueries({ queryKey: ["tokens"] })}
        />
      </td>
    </tr>
  );
}

/** The API tokens of the signed-in user. */
export function TokensView() {
  const now = useNow(30_000);
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const [created, setCreated] = useState<NewApiToken | null>(null);
  const { access } = useEnv();
  const [everyone, setEveryone] = useState(false); // the tokens of the others, for who administers them
  const all = everyone && access.tokensAdmin;
  const { data, error, refetch } = useQuery(queries.tokens(all));

  const ask = { name: params.get("name") ?? "", challenge: params.get("challenge") ?? "", callback: params.get("callback") ?? "", state: params.get("state") ?? "", claims: params.get("claims") === "1" };
  const refuse = () =>
    setParams(
      (p) => {
        for (const k of ["name", "challenge", "callback", "state", "claims"]) p.delete(k);
        return p;
      },
      { replace: true },
    );

  return (
    <section aria-labelledby="tok-title" className="space-y-4">
      <div>
        <h1 id="tok-title" className="text-xl font-semibold text-ink">
          API tokens
        </h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-2">
          For scripts and coding agents: they read <span className="font-mono text-xs">/api/v1</span> in your name, what you
          read at most, and never touch the exceptions. Sent as{" "}
          <span className="font-mono text-xs">Authorization: Bearer pd_…</span>
        </p>
      </div>

      {!access.tokens ? (
        <p className="rounded-lg border border-line bg-surface p-4 text-sm text-ink-2">
          Your groups are not given the making of API tokens. The ones listed here keep working until they expire, and you can
          revoke them.
        </p>
      ) : ask.challenge && ask.callback ? (
        <Connect request={ask} onCancel={refuse} />
      ) : created ? (
        <Created token={created} onDone={() => setCreated(null)} />
      ) : (
        <NewToken
          onCreated={(t) => {
            setCreated(t);
            void qc.invalidateQueries({ queryKey: ["tokens"] });
          }}
        />
      )}

      {access.tokensAdmin && (
        <Toggle
          on={everyone}
          onClick={() => setEveryone(!everyone)}
          title="You administer the API tokens: list the ones of every user, and revoke those of somebody who left"
        >
          Tokens of everyone
        </Toggle>
      )}
      <Card>
        {!data && error ? (
          <ErrorState error={error} onRetry={() => void refetch()} />
        ) : !data ? (
          <SkeletonRows rows={2} />
        ) : data.items.length === 0 ? (
          <EmptyState icon="terminal" title="No tokens">
            Create one above, or run “paindash-agent login” on the computer that needs it.
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b border-line bg-page text-left text-xs text-muted">
                <tr>
                  {["Name", ...(all ? ["Owner"] : []), "Created", "Last used", "Expires"].map((h) => (
                    <th key={h} scope="col" className="px-4 py-2 font-medium whitespace-nowrap">
                      {h}
                    </th>
                  ))}
                  <th scope="col" className="relative px-4 py-2">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((t) => (
                  <Row key={t.id} t={t} now={now} owner={all} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </section>
  );
}
