import { defineConfig } from "@playwright/test";

// End-to-end tests against the local eclipse-cctv compose stack (cloud on 127.0.0.1:18080,
// gateway-sim with SYNTHETIC cameras only). Uses the installed Google Chrome (H.264 decoding).
export default defineConfig({
  testDir: ".",
  timeout: 240_000,
  expect: { timeout: 45_000 },
  workers: 1,
  reporter: [["list"]],
  outputDir: "../../../../tests/e2e/test-results",
  use: {
    baseURL: "http://localhost:18080",
    channel: "chrome",
    headless: true,
    viewport: { width: 1440, height: 900 },
    launchOptions: { args: ["--allow-loopback-in-peer-connection", "--autoplay-policy=no-user-gesture-required"] },
  },
});
