import { expect, test } from "@playwright/test";

// The demo, end to end, in a real browser (contribs/smoke-test): the pages show
// their data, without an error in the console, and fit their window.

type Workload = { cluster: string; namespace: string; kind: string; name: string };
let workload: Workload;

test.beforeAll(async ({ request }) => {
  const items = async (path: string) => (await (await request.get(path)).json()).items ?? [];
  // The demo scans its images one by one: wait for something to fix.
  await expect
    .poll(
      async () => {
        workload = (await items("/api/workloads?env=prod")).find((w: { fixable: number }) => w.fixable > 0);
        return Boolean(workload) && (await items("/api/v1/fix-tasks?env=prod")).length > 0;
      },
      { timeout: 90_000 },
    )
    .toBe(true);
});

let errors: string[];
test.beforeEach(({ page }) => {
  errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });
});
test.afterEach(() => expect(errors).toEqual([]));

for (const [name, path, heading] of [
  ["to fix", "/", /^To fix/],
  ["workloads", "/workloads", /^Workloads/],
  ["all vulnerabilities", "/vulns", /^All vulnerabilities/],
  ["packages", "/packages?q=openssl", /^Packages/],
  ["exceptions", "/exceptions", /^Exceptions/],
  ["environments", "/overview", /^Environments/],
] as const) {
  test(`${name} page`, async ({ page }) => {
    await page.goto(path);
    await expect(page.getByRole("heading", { name: heading, level: 1 })).toBeVisible();
    await expect(page).toHaveURL(/env=prod/);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  });
}

test("the environments side by side, each a click away", async ({ page }) => {
  await page.goto("/overview?env=prod");
  // Without authentication, the access is the one of an editor of everything.
  await expect(page.getByText("Partial view")).toHaveCount(0);
  await expect(page.getByRole("row", { name: /^prod/ })).toHaveAttribute("aria-current", "true");
  await page.getByRole("row", { name: /^test/ }).getByRole("button", { name: "test" }).click();
  await expect(page).toHaveURL(/env=test/);
  await expect(page.getByRole("row", { name: /^test/ })).toHaveAttribute("aria-current", "true");
});

test("a workload and its fix prompt", async ({ page }) => {
  await page.goto(`/workloads/${workload.cluster}/${workload.namespace}/${workload.kind}/${workload.name}?env=prod`);
  await expect(page.getByRole("heading", { level: 1 })).toContainText(workload.name);
  await page.getByRole("button", { name: "Fix prompt" }).click();
  const drawer = page.getByRole("dialog");
  await drawer.getByText("All fixable").click();
  await expect(drawer.getByLabel("Prompt", { exact: true })).toContainText("## Task");
});

test("an exception hides a finding until it is revoked", async ({ page, request }) => {
  const { items } = await (await request.get("/api/findings?env=prod")).json();
  const f = items[0];
  await page.goto(`/vulns?env=prod&q=${f.vulnId}`);
  await page.getByText(f.vulnId).first().click();
  const drawer = page.getByRole("dialog");
  await drawer.getByRole("button", { name: /Mark as not affected/ }).click();
  await drawer.getByRole("radio", { name: "All workloads" }).check();
  await drawer.getByLabel("Justification").selectOption("component_not_present");
  await drawer.getByLabel(/^Statement/).fill("Recorded by the smoke test.");
  await drawer.getByRole("button", { name: "Record exception" }).click();
  await expect(drawer.getByText("Exception recorded for")).toBeVisible();

  await page.goto("/exceptions?env=prod");
  const row = page.getByRole("row", { name: new RegExp(f.vulnId) });
  await row.getByRole("button", { name: "Revoke" }).click();
  await row.getByRole("button", { name: "Confirm revoke" }).click();
  await expect(row.getByText("revoked", { exact: true })).toBeVisible();
});

test("what the Go binaries do not link is listed on request", async ({ page, request }) => {
  await expect
    .poll(async () => (await (await request.get("/api/summary?env=prod")).json()).notLinked, { timeout: 90_000 })
    .toBeGreaterThan(0);
  await page.goto("/vulns?env=prod");
  await expect(page.getByRole("heading", { name: /^All vulnerabilities/, level: 1 })).toBeVisible();
  await expect(page.getByText("Not linked", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: /^Show not linked/ }).click();
  await expect(page).toHaveURL(/not-linked=1/);
  const row = page.getByRole("row").filter({ hasText: "Not linked" }).first();
  await row.getByRole("button").first().click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByText("Vulnerable functions, none of them linked")).toBeVisible();
  await expect(drawer.getByText("nothing to fix here")).toBeVisible();
  await expect(drawer.getByRole("button", { name: /Mark as not affected/ })).toHaveCount(0);
  await expect(drawer.getByRole("heading", { name: "Fix prompt" })).toHaveCount(0);
  // The export has them when asked, and only then.
  const statements = async (path: string) => (await (await request.get(path)).json()).statements.length;
  expect(await statements("/api/exceptions/openvex?include=not-linked")).toBeGreaterThan(await statements("/api/exceptions/openvex"));
});

test("who runs a package, in every environment", async ({ page, request }) => {
  await expect
    .poll(async () => (await (await request.get("/api/v1/packages?q=openssl")).json()).total, { timeout: 90_000 })
    .toBeGreaterThan(0);
  await page.goto("/packages?env=prod");
  await expect(page.getByText("Search a package")).toBeVisible();
  await page.getByLabel("Name of a package").fill("OpenSS");
  await expect(page).toHaveURL(/q=OpenSS/);
  const item = page.getByRole("button", { name: "openssl", exact: true });
  await expect(item).toBeVisible();
  if ((await item.getAttribute("aria-expanded")) === "false") await item.click();
  const row = page.getByRole("table").getByRole("row").nth(1);
  await expect(row).toContainText("/var/lib/dpkg/status");
  const name = await row.getByRole("link").innerText();
  await row.getByRole("link").click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText(name.split("/")[1]);
});

test("somebody takes a pull request, and gives it back", async ({ page }) => {
  await page.goto("/?env=prod&by=pr");
  await page.getByRole("button", { name: /^(Fix|Pin|Bump) / }).first().click();
  const drawer = page.getByRole("dialog");
  await expect(drawer.getByLabel("Prompt", { exact: true })).toContainText("## Rules");
  await drawer.getByRole("button", { name: /on it$/ }).click();
  await expect(drawer.getByText("anonymous is on it")).toBeVisible();
  await drawer.getByRole("button", { name: "Release" }).click();
  await expect(drawer.getByRole("button", { name: /on it$/ })).toBeVisible();
});

test("the live feed connects", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByText("Live", { exact: true })).toBeVisible({ timeout: 20_000 });
});
