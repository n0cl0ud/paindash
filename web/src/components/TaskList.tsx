import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type ReactNode } from "react";
import { api, ApiError, queries } from "../api/client";
import type { FixTask, TaskClaim } from "../api/types";
import { cx } from "../lib/cx";
import { atLeast, useEnv } from "../lib/env";
import { absDate, plural, relTime, SEV_BG } from "../lib/format";
import { inScope } from "../lib/scope";
import { KevBadge, ExposureMark } from "./Badges";
import { COPY_BLOCKED, CopyButton, useCopy } from "./CopyButton";
import { Drawer } from "./Drawer";
import { Icon } from "./Icon";
import { Card, EmptyState, ErrorState, Skeleton, SkeletonRows } from "./States";

const KIND: Record<FixTask["kind"], { title: (t: FixTask) => string; hint: string }> = {
  source: { title: (t) => `Fix ${t.repo}`, hint: "In the source repository: the code, or the Dockerfile" },
  pin: { title: (t) => `Pin ${shortImage(t.image)}`, hint: "Deploy the image that an earlier environment already runs" },
  bump: { title: (t) => `Bump ${shortImage(t.image)}`, hint: "Move to the closest release that fixes it" },
};

const shortImage = (image: string) => image.split("/").slice(-2).join("/");
const prNumber = (url: string) => url.slice(url.lastIndexOf("/") + 1);
const vulnCount = (t: FixTask) => new Set(t.changes.flatMap((c) => c.packages.flatMap((p) => p.vulns.map((v) => v.id)))).size;

function ClaimBadge({ c }: { c: TaskClaim }) {
  const who = `${c.by}${c.via ? ` (${c.via})` : ""}`;
  const base = "inline-flex items-center gap-1 rounded border px-1.5 py-px text-[11px] font-semibold whitespace-nowrap";
  if (c.pullRequest) {
    return (
      <a
        href={c.pullRequest}
        target="_blank"
        rel="noreferrer"
        onClick={(e) => e.stopPropagation()}
        title={`By ${who}, ${relTime(c.at)}`}
        className={cx(base, "relative z-10 border-good/40 bg-good/10 text-good-text hover:underline")}
      >
        <Icon name="github" className="size-3" /> PR #{prNumber(c.pullRequest)} open
      </a>
    );
  }
  return (
    <span className={cx(base, "border-accent/50 bg-accent-fill/15 text-accent")} title={`Until ${absDate(c.expiresAt)}`}>
      <Icon name="clock" className="size-3" /> {who} is on it
    </span>
  );
}

function Row({ t, onOpen }: { t: FixTask; onOpen: () => void }) {
  const places = [...new Set(t.changes.map((c) => `${c.workload.namespace}/${c.workload.name}`))];
  return (
    <li className="relative border-b border-line py-3 pr-4 pl-5 last:border-b-0 hover:bg-surface-2">
      <span className={cx("absolute inset-y-0 left-0 w-1", SEV_BG[t.priority.severity])} aria-hidden="true" />
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <button
          type="button"
          onClick={onOpen}
          className="text-left font-semibold break-all text-ink after:absolute after:inset-0 hover:underline"
        >
          {KIND[t.kind].title(t)}
        </button>
        {t.priority.kev && <KevBadge />}
        <ExposureMark exposure={t.priority.exposure} />
        {t.claim && <ClaimBadge c={t.claim} />}
      </div>
      <p className="mt-1 text-sm text-ink-2">
        {plural(vulnCount(t), "vulnerability", "vulnerabilities")}, worst {t.priority.severity.toLowerCase()} ·{" "}
        {t.repo ? (
          <>
            pull request on <span className="font-mono text-xs">{t.repo}</span>
          </>
        ) : (
          "pull request on the repository of the manifests"
        )}
      </p>
      <p className="mt-0.5 truncate text-xs text-muted" title={places.join(", ")}>
        {places.slice(0, 4).join(", ")}
        {places.length > 4 && ` and ${places.length - 4} more`}
      </p>
    </li>
  );
}

function TaskDrawer({ task, onClose }: { task: FixTask; onClose: () => void }) {
  const { env, access } = useEnv();
  const qc = useQueryClient();
  const meta = useQuery(queries.meta()).data;
  const { data, error, refetch } = useQuery(queries.fixTask(env, task.id));
  const preRef = useRef<HTMLPreElement>(null);
  const { state, copy } = useCopy(preRef);
  const claim = data?.claim ?? null;
  // Reserving takes the role fixer, releasing the task of somebody else the role editor.
  const fixes = atLeast(access, "fixer");
  const mine = claim !== null && fixes && (atLeast(access, "editor") || claim.by === meta?.user?.email);
  const change = useMutation({
    mutationFn: () => api.changeClaim(task.id, claim ? "release" : "claim"),
    onSettled: () => qc.invalidateQueries({ queryKey: ["findings", env, "tasks"] }),
  });
  return (
    <Drawer
      titleId="task-title"
      onClose={onClose}
      header={
        <>
          <h2 id="task-title" className="text-lg font-semibold break-all text-ink">
            {KIND[task.kind].title(task)}
          </h2>
          <p className="mt-1 text-sm text-muted">{KIND[task.kind].hint}. Paste it into any coding agent, or do it yourself.</p>
        </>
      }
    >
      <div className="flex flex-wrap items-center gap-3">
        {claim && <ClaimBadge c={claim} />}
        {data && (claim ? mine : fixes) && (
          <button
            type="button"
            disabled={change.isPending}
            onClick={() => change.mutate()}
            className="rounded-lg border border-line bg-surface px-3 py-1.5 text-sm font-medium text-ink-2 hover:border-line-strong hover:text-ink disabled:opacity-40"
          >
            {claim ? "Release" : "I’m on it"}
          </button>
        )}
        <CopyButton state={state} disabled={!data} onClick={() => data?.prompt && void copy(data.prompt)} className="ml-auto" />
      </div>
      {change.error && (
        <p role="alert" className="text-sm text-bad-text">
          {change.error instanceof ApiError ? change.error.detail || change.error.message : "The server cannot be reached."}
        </p>
      )}
      {state === "failed" && <p className="text-sm text-ink-2">{COPY_BLOCKED}</p>}
      {data?.prompt ? (
        <pre
          ref={preRef}
          tabIndex={0}
          aria-label="Prompt"
          className="overflow-x-auto rounded-lg border border-line bg-page p-3 font-mono text-xs whitespace-pre-wrap text-ink"
        >
          {data.prompt}
        </pre>
      ) : error instanceof ApiError && error.status === 404 ? (
        <EmptyState icon="check" tone="good" title="Nothing left to do">
          The images of this task changed, or it has nothing left to fix.
        </EmptyState>
      ) : error ? (
        <ErrorState error={error} onRetry={() => void refetch()} />
      ) : (
        <Skeleton className="h-64 w-full" />
      )}
    </Drawer>
  );
}

/** The work to do, one row per pull request. */
export function TaskList({ empty }: { empty: ReactNode }) {
  const { env, scope } = useEnv();
  const { data, error, refetch } = useQuery(queries.fixTasks(env));
  const [open, setOpen] = useState<FixTask | null>(null);
  // The exposure is the one of the most urgent vulnerability, not of each workload.
  const tasks = data?.items.filter(
    (t) =>
      t.changes.some((c) => inScope({ ...scope, exp: [] }, c.workload)) &&
      (scope.exp.length === 0 || scope.exp.includes(t.priority.exposure)),
  );
  return (
    <>
      <Card>
        {!tasks && error ? (
          <ErrorState error={error} onRetry={() => void refetch()} />
        ) : !tasks ? (
          <SkeletonRows />
        ) : tasks.length === 0 ? (
          empty
        ) : (
          <ul>
            {tasks.map((t) => (
              <Row key={t.id} t={t} onOpen={() => setOpen(t)} />
            ))}
          </ul>
        )}
      </Card>
      {open && <TaskDrawer task={open} onClose={() => setOpen(null)} />}
    </>
  );
}
