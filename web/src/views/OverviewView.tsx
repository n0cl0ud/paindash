import { useQueries } from "@tanstack/react-query";
import { useLocation, useNavigate } from "react-router";
import { queries } from "../api/client";
import { Icon } from "../components/Icon";
import { SeverityBar, SeverityLegend } from "../components/SeverityBar";
import { Card, Skeleton } from "../components/States";
import { cx } from "../lib/cx";
import { atLeast, useEnv, withEnv } from "../lib/env";
import { int } from "../lib/format";

const SHOWN = ["Critical", "High", "Medium", "Low"] as const;

/**
 * Every environment side by side, by its numbers alone: what somebody with
 * the role "summary" reads, and where the others compare the environments.
 */
export function OverviewView() {
  const { env, envs, scope, exposureAvailable, access } = useEnv();
  const navigate = useNavigate();
  const location = useLocation();
  const results = useQueries({ queries: envs.map((e) => queries.summary(e.name, scope)) });
  const max = Math.max(
    1,
    ...results.map((r) => (r.data ? SHOWN.reduce((n, s) => n + r.data.bySeverity[s], 0) : 0)),
  );
  const show = (name: string) => navigate({ pathname: location.pathname, search: withEnv(location.search, name) });
  const num = "px-4 py-2.5 text-right tabular-nums whitespace-nowrap";

  return (
    <section aria-labelledby="overview-title" className="space-y-3">
      <div>
        <h1 id="overview-title" className="text-xl font-semibold text-ink">
          Environments
        </h1>
        <p className="mt-1 max-w-3xl text-sm text-ink-2">
          What runs in each environment, by its numbers: distinct vulnerabilities, counted once per environment.
          {access.restricted && " They are those of the part that your groups are given."}
          {!atLeast(access, "reader") && " Your role reads the numbers, not what they are made of."}
        </p>
      </div>
      <Card>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-line bg-page text-left text-xs text-muted">
              <tr>
                <th scope="col" className="px-4 py-2 font-medium">
                  Environment
                </th>
                <th scope="col" className="px-4 py-2 text-right font-medium whitespace-nowrap">
                  Exploited (KEV)
                </th>
                <th scope="col" className="px-4 py-2 text-right font-medium whitespace-nowrap">
                  Critical with fix
                </th>
                <th scope="col" className="px-4 py-2 font-medium">
                  Vulnerabilities
                  <SeverityLegend className="mt-1 font-normal" />
                </th>
                <th scope="col" className="px-4 py-2 text-right font-medium whitespace-nowrap">
                  Affected workloads
                </th>
                {exposureAvailable && (
                  <th scope="col" className="px-4 py-2 text-right font-medium whitespace-nowrap">
                    Internet-facing
                  </th>
                )}
                <th scope="col" className="px-4 py-2 text-right font-medium whitespace-nowrap">
                  Images scanned
                </th>
                <th scope="col" className="px-4 py-2 text-right font-medium whitespace-nowrap">
                  Excepted
                </th>
              </tr>
            </thead>
            <tbody>
              {envs.map((e, i) => {
                const { data, isError } = results[i];
                const current = e.name === env;
                return (
                  <tr
                    key={e.name}
                    onClick={() => show(e.name)}
                    aria-current={current ? "true" : undefined}
                    className={cx("cursor-pointer border-b border-line last:border-0 hover:bg-surface-2", current && "bg-surface-2")}
                  >
                    <th scope="row" className="px-4 py-2.5 text-left font-normal">
                      <button
                        type="button"
                        onClick={(ev) => {
                          ev.stopPropagation();
                          show(e.name);
                        }}
                        className="font-medium text-ink hover:underline"
                      >
                        {e.name}
                      </button>
                      <span className="ml-2 text-xs text-muted">
                        {e.clusters.length === 1 ? e.clusters[0] : `${e.clusters.length} clusters`}
                      </span>
                    </th>
                    {!data ? (
                      <td colSpan={exposureAvailable ? 7 : 6} className="px-4 py-2.5 text-muted">
                        {isError ? "Unavailable right now" : <Skeleton className="h-4 w-64" />}
                      </td>
                    ) : (
                      <>
                        <td className={num}>
                          {data.kev > 0 ? (
                            <span className="rounded bg-kev px-1.5 py-px text-xs font-bold text-white">{int(data.kev)}</span>
                          ) : (
                            <span className="text-muted">0</span>
                          )}
                        </td>
                        <td className={cx(num, data.criticalFixable > 0 ? "font-semibold text-bad-text" : "text-muted")}>
                          {int(data.criticalFixable)}
                        </td>
                        <td className="px-4 py-2.5">
                          <SeverityBar counts={data.bySeverity} max={max} />
                        </td>
                        <td className={cx(num, "text-ink-2")}>
                          <span className={data.workloadsAffected > 0 ? "text-ink" : "text-muted"}>{int(data.workloadsAffected)}</span>
                          <span className="text-muted"> / {int(data.workloadsTotal)}</span>
                        </td>
                        {exposureAvailable && (
                          <td className={cx(num, data.internetAffected > 0 ? "font-medium text-accent" : "text-muted")}>
                            {int(data.internetAffected)}
                          </td>
                        )}
                        <td className={cx(num, "text-ink-2")}>
                          {data.images.failed > 0 && (
                            <span className="mr-2 inline-flex items-center gap-1 font-medium text-warn-text">
                              <Icon name="alert" className="size-3" />
                              {int(data.images.failed)} failed
                            </span>
                          )}
                          {int(data.images.scanned)}
                          <span className="text-muted"> / {int(data.images.total)}</span>
                        </td>
                        <td className={cx(num, data.excepted > 0 ? "text-ink-2" : "text-muted")}>{int(data.excepted)}</td>
                      </>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
    </section>
  );
}
