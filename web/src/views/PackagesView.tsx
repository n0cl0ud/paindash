import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { queries } from "../api/client";
import type { InstalledPackage, PackageContainer, PackageVersion } from "../api/types";
import { ExposureMark } from "../components/Badges";
import { Icon } from "../components/Icon";
import { Card, EmptyState, ErrorState, SkeletonRows } from "../components/States";
import { cx } from "../lib/cx";
import { useEnv, withEnv } from "../lib/env";
import { workloadPath } from "../lib/findings";
import { int, plural } from "../lib/format";

const SHOWN_VERSIONS = 8;
const enc = encodeURIComponent;
const keyOf = (p: InstalledPackage) => JSON.stringify([p.type, p.name]);

function VersionChip({ v }: { v: PackageVersion }) {
  return (
    <span
      title={`${plural(v.workloads, "workload")} in ${v.envs.join(", ")}`}
      className="inline-flex items-baseline gap-1.5 rounded-md border border-line bg-page px-1.5 py-0.5 font-mono text-xs"
    >
      <span className="text-ink">{v.version || "no version"}</span>
      <span className="font-sans text-muted">×{int(v.workloads)}</span>
    </span>
  );
}

function ContainerRow({ version, c }: { version: string; c: PackageContainer }) {
  return (
    <tr className="border-t border-line align-top">
      <td className="py-2 pr-4 pl-10 font-mono text-[13px] whitespace-nowrap text-ink">{version || "no version"}</td>
      <td className="px-4 py-2 whitespace-nowrap text-ink-2">{c.env}</td>
      <td className="px-4 py-2 whitespace-nowrap">
        <span className="inline-flex items-center gap-1.5">
          <ExposureMark exposure={c.exposure} />
          {/* The page of a workload is the one of its env, without the scope of another tab. */}
          <Link to={withEnv(workloadPath(c), c.env)} className="font-mono text-[13px] text-ink hover:underline">
            {c.namespace}/{c.name}
          </Link>
        </span>
        <span className="block text-xs text-muted">
          {c.kind} · {c.container} · {c.cluster}
        </span>
      </td>
      <td className="px-4 py-2 font-mono text-xs break-all text-ink-2">
        <span className="block min-w-52">{c.image}</span>
      </td>
      <td className="px-4 py-2 font-mono text-xs break-all text-ink-2">
        {c.locations.map((l) => (
          <span key={l} className="block min-w-52">
            {l}
          </span>
        ))}
      </td>
    </tr>
  );
}

/** The containers that have a package: asked when it is opened. */
function Containers({ p }: { p: InstalledPackage }) {
  const { data, error, refetch } = useQuery(queries.packages({ name: p.name }));
  if (!data) return error ? <ErrorState error={error} onRetry={() => void refetch()} /> : <SkeletonRows rows={2} />;
  // The answer has the packages of that name, whatever its case and their type.
  const versions = data.items.find((x) => keyOf(x) === keyOf(p))?.versions ?? [];
  return (
    <div className="overflow-x-auto border-t border-line bg-page">
      <table className="w-full text-sm">
        <thead className="text-left text-xs text-muted">
          <tr>
            {["Version", "Environment", "Workload", "Image", "Where in the image"].map((h, i) => (
              <th key={h} scope="col" className={cx("px-4 py-2 font-medium whitespace-nowrap", i === 0 && "pl-10")}>
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {versions.flatMap((v) =>
            (v.containers ?? []).map((c) => (
              <ContainerRow
                key={[v.version, c.env, c.cluster, c.namespace, c.kind, c.name, c.container, c.digest].join("|")}
                version={v.version}
                c={c}
              />
            )),
          )}
        </tbody>
      </table>
      {data.truncated && <p className="border-t border-line px-10 py-2 text-xs text-muted">Too many to list: some are missing.</p>}
    </div>
  );
}

function PackageItem({ p, open, onToggle }: { p: InstalledPackage; open: boolean; onToggle: () => void }) {
  const { env } = useEnv();
  const envs = [...new Set(p.versions.flatMap((v) => v.envs))];
  const more = p.versions.length - SHOWN_VERSIONS;
  return (
    <li className="border-b border-line last:border-0">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
        <button
          type="button"
          aria-expanded={open}
          onClick={onToggle}
          className="inline-flex min-w-0 items-center gap-2 text-left hover:underline"
        >
          <Icon name="chevronDown" className={cx("size-4 shrink-0 text-muted transition-transform", !open && "-rotate-90")} />
          <span className="font-mono text-sm font-semibold break-all text-ink">{p.name}</span>
        </button>
        <span className="text-xs text-muted">{p.type}</span>
        <span className="flex flex-wrap gap-1.5">
          {p.versions.slice(0, SHOWN_VERSIONS).map((v) => (
            <VersionChip key={v.version} v={v} />
          ))}
          {more > 0 && <span className="self-center text-xs text-muted">+{int(more)} versions</span>}
        </span>
        <span className="ml-auto inline-flex items-center gap-4 text-xs text-ink-2">
          {envs.join(", ")}
          <Link
            to={withEnv(`/vulns?q=${enc(p.name)}`, envs.includes(env) ? env : envs[0])}
            className="font-medium text-accent hover:underline"
          >
            Vulnerabilities
          </Link>
        </span>
      </div>
      {open && <Containers p={p} />}
    </li>
  );
}

/** Who runs a package, whether a vulnerability is known in it or not: every env at once. */
export function PackagesView() {
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const ready = [...q].length >= 2;

  // Typed locally, pushed to the URL after a short pause.
  const [text, setText] = useState(q);
  useEffect(() => {
    if (text.trim() === q) return;
    const t = window.setTimeout(
      () =>
        setParams(
          (p) => {
            if (text.trim()) p.set("q", text.trim());
            else p.delete("q");
            return p;
          },
          { replace: true },
        ),
      250,
    );
    return () => window.clearTimeout(t);
    // Only when the text changes.
    // oxlint-disable-next-line react-hooks/exhaustive-deps
  }, [text]);

  const { data, error, refetch, isPlaceholderData } = useQuery({
    ...queries.packages({ q }),
    enabled: ready,
    placeholderData: (prev) => prev,
  });
  const [opened, setOpened] = useState<Record<string, boolean>>({});

  return (
    <section aria-labelledby="pkg-title">
      <div className="mb-3 flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h1 id="pkg-title" className="text-xl font-semibold text-ink">
          Packages <span className="font-normal text-muted">all envs</span>
        </h1>
        {ready && data && (
          <p className="text-sm text-muted">
            {plural(data.total, "package")}
            {data.total > data.items.length && ` · ${int(data.items.length)} shown, refine the search`}
            {data.truncated && " · some versions are missing, refine the search"}
            {data.imagesNotSearched > 0 && (
              <span
                className="font-medium text-warn-text"
                title="Images that wait for their scan, whose scan failed, or that declare too many packages: what they contain is not known, or not all of it"
              >
                {" "}
                · {plural(data.imagesNotSearched, "image")} not searched
              </span>
            )}
          </p>
        )}
      </div>
      <p className="mb-3 max-w-3xl text-sm text-ink-2">
        What the running images contain, from their SBOM, with a known vulnerability or without: who has a library, in
        which versions.
      </p>
      <label className="relative mb-3 block w-full sm:w-96">
        <span className="sr-only">Name of a package</span>
        <Icon name="search" className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted" />
        <input
          type="search"
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Name of a package, or a part of it"
          maxLength={200}
          className="w-full rounded-lg border border-line bg-surface py-1.5 pr-3 pl-8 text-sm text-ink placeholder:text-muted focus:border-accent-fill focus:outline-none"
        />
      </label>

      <Card className={cx("transition-opacity", isPlaceholderData && "opacity-60")}>
        {!ready ? (
          <EmptyState icon="search" title="Search a package">
            Two characters at least: log4j, openssl, golang.org/x/net…
          </EmptyState>
        ) : !data && error ? (
          <ErrorState error={error} onRetry={() => void refetch()} />
        ) : !data ? (
          <SkeletonRows rows={5} />
        ) : data.items.length === 0 ? (
          <EmptyState icon="box" title="No running image has it">
            {data.imagesNotSearched > 0
              ? `Except maybe the ${plural(data.imagesNotSearched, "image")} whose content is not known, or not all of it.`
              : "Packages go by the name that their ecosystem gives them, such as log4j-core or libssl3."}
          </EmptyState>
        ) : (
          <ul>
            {data.items.map((p) => (
              <PackageItem
                key={keyOf(p)}
                p={p}
                open={opened[keyOf(p)] ?? data.items.length === 1}
                onToggle={() => setOpened((o) => ({ ...o, [keyOf(p)]: !(o[keyOf(p)] ?? data.items.length === 1) }))}
              />
            ))}
          </ul>
        )}
      </Card>
    </section>
  );
}
