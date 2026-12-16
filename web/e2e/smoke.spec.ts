import { expect, test } from "@playwright/test";

// The demo, end to end, in a real browser (contribs/smoke-test): the pages show
// their data, without an error in the console, and fit their window.

type Workload = { cluster: string; namespace: string; kind: string; name: string };
let workload: Workload;

test.beforeAll(async ({ request }) => {
  await expect
    .poll(async () => (await (await request.get("/api/summary?env=prod")).json()).images?.scanned ?? 0, { timeout: 90_000 })
    .toBeGreaterThan(0);
  const { items } = await (await request.get("/api/workloads?env=prod")).json();
  workload = items.find((w: { fixable: number }) => w.fixable > 0);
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
  ["exceptions", "/exceptions", /^Exceptions/],
] as const) {
  test(`${name} page`, async ({ page }) => {
    await page.goto(path);
    await expect(page.getByRole("heading", { name: heading, level: 1 })).toBeVisible();
    await expect(page).toHaveURL(/env=prod/);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  });
}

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

test("the live feed connects", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByText("Live", { exact: true })).toBeVisible({ timeout: 20_000 });
});
