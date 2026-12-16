import { defineConfig } from "@playwright/test";

const phone = { viewport: { width: 390, height: 844 }, colorScheme: "dark" } as const;

export default defineConfig({
  testDir: "e2e",
  outputDir: process.env.SMOKE_OUTPUT ?? "test-results",
  workers: 1, // one demo for all
  retries: process.env.CI ? 1 : 0,
  reporter: "list",
  use: {
    baseURL: process.env.BASE_URL ?? "http://localhost:8080",
    launchOptions: { args: ["--mute-audio"] },
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
  },
  projects: [
    { name: "desktop", use: { viewport: { width: 1440, height: 900 } } },
    { name: "phone", use: phone, grepInvert: /exception hides|takes a pull request|live feed/ },
  ],
});
