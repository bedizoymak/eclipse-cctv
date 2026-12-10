// Eclipse web client end-to-end test (synthetic cameras only).
// Prerequisites: `docker compose up -d` (eclipse-cctv), an owner account created with
// `probe owner-bootstrap --state-dir data/lab/owner`, gateway-sim enrolled.
import { execFileSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { expect, test, type CDPSession, type Page } from "@playwright/test";

const ROOT = fileURLToPath(new URL("../../../../", import.meta.url));
const SHOTS = ROOT + "docs/screenshots/";
mkdirSync(SHOTS, { recursive: true });

function sh(cmd: string, args: string[]): string {
  return execFileSync(cmd, args, { cwd: ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

function inviteToken(): string {
  const out = sh(ROOT + "services/bin/probe.exe", ["owner-invite", "--state-dir", "data/lab/owner"]);
  return JSON.parse(out).token as string;
}

function pairingCode(): string {
  const out = sh("docker", ["compose", "exec", "-T", "gateway-sim", "gateway", "pair", "--role", "admin"]);
  const m = out.match(/EC1\.[A-Za-z0-9_.]+/);
  if (!m) throw new Error("no pairing code in gateway output");
  return m[0];
}

async function virtualAuthenticator(page: Page): Promise<CDPSession> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  return cdp;
}

async function shot(page: Page, name: string) {
  await page.screenshot({ path: SHOTS + name + ".png", fullPage: false });
}

async function waitTiles(page: Page, n: number) {
  await expect
    .poll(async () => page.locator('[data-testid^="tile-"][data-state="live"][data-e2e="1"]').count(), { timeout: 60_000, intervals: [1000] })
    .toBeGreaterThanOrEqual(n);
}

test.describe.configure({ mode: "serial" });

test("web client: passkey invite, pairing, E2E live grid, playback, devices, security log", async ({ page, browser }) => {
  const cspErrors: string[] = [];
  page.on("console", (m) => {
    if (/Content.Security.Policy|Refused to/i.test(m.text())) cspErrors.push(m.text());
    if (m.text().startsWith("[eclipse]") && /control|pc=failed/.test(m.text())) console.log(m.text());
  });
  await virtualAuthenticator(page);

  // 1. Login page
  await page.goto("/");
  await page.evaluate(() => localStorage.setItem("eclipse.debug", "1"));
  await expect(page.getByRole("button", { name: "Sign in with passkey" })).toBeVisible();
  await shot(page, "01-login");

  // 2. Register a second user via invite with a (virtual) passkey
  const email = `viewer-${Date.now()}@lab.invalid`;
  await page.getByRole("button", { name: "I have an invite" }).click();
  await page.getByLabel("Invite token").fill(inviteToken());
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Display name").fill("Lab viewer");
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await expect(page.getByText(email)).toBeVisible();

  // 3. Pair with gateway-sim (code from the gateway CLI, key pinned via fingerprint)
  await page.getByRole("link", { name: "Pair gateway" }).click();
  await page.getByLabel("Pairing code").fill(pairingCode());
  await page.getByRole("button", { name: "Pair", exact: true }).click();
  await expect(page.getByText(/Paired with gw_.* as admin/)).toBeVisible();

  // 4. Dashboard over the E2E control channel
  await page.getByRole("link", { name: "Dashboard" }).click();
  await expect(page.getByText(/^\d+\/\d+$/).first()).toBeVisible({ timeout: 60_000 });
  await shot(page, "02-dashboard-dark");

  // 5. Live 4-grid: every tile must be live AND E2E verified
  await page.getByRole("link", { name: "Live" }).click();
  await page.getByRole("button", { name: "4", exact: true }).click();
  await waitTiles(page, 4);
  await expect(page.locator('[data-testid="live-grid"] [data-testid^="tile-"]')).toHaveCount(4);
  await expect(page.locator('[data-testid^="tile-"]').first()).toContainText("sub");
  await page.waitForTimeout(2500); // let stats overlay update
  await shot(page, "03-live-4-grid");
  const pairs = await page.locator('[data-testid^="tile-"]').allInnerTexts();
  console.log("ICE pairs (4-grid):", pairs.map((t) => t.match(/(host|srflx|prflx|relay)\/(host|srflx|prflx|relay)/)?.[0] ?? "?").join(", "));

  // 6. Live 9-grid
  await page.getByRole("button", { name: "9", exact: true }).click();
  await waitTiles(page, 9);
  await page.waitForTimeout(2500);
  await shot(page, "04-live-9-grid");

  // 7. Fullscreen switches the tile to the main stream
  const first = page.locator('[data-testid^="tile-"]').first();
  await first.dblclick();
  await expect(first).toContainText("main", { timeout: 20_000 });
  await expect(first).toHaveAttribute("data-e2e", "1", { timeout: 60_000 });
  await page.waitForTimeout(2500);
  await shot(page, "05-fullscreen-main");
  await page.evaluate(() => document.exitFullscreen().catch(() => undefined));

  // 8. Recordings timeline + encrypted playback over E2E session
  await page.getByRole("link", { name: "Recordings" }).click();
  await expect(page.locator('[data-testid="timeline"] [role="listitem"]').first()).toBeVisible({ timeout: 60_000 });
  await page.getByRole("button", { name: "1 h" }).click();
  await expect(page.getByRole("button", { name: "1 h" })).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("button", { name: "24 h" })).toHaveAttribute("aria-pressed", "false");
  await page.mouse.move(0, 0);
  await shot(page, "06-recordings-timeline");
  await page.getByRole("button", { name: "Play" }).nth(1).click();
  const pb = page.locator('[data-testid^="tile-"]');
  await expect(pb).toHaveAttribute("data-state", "live", { timeout: 60_000 });
  await expect(pb).toHaveAttribute("data-e2e", "1");
  await page.waitForTimeout(2000);
  await shot(page, "07-recording-playback");

  // 8b. Motion history (ONVIF events, delivered over the E2E control channel)
  await page.getByRole("link", { name: "Motion" }).click();
  await expect(page.getByTestId("motion-list").locator("li").first()).toBeVisible({ timeout: 60_000 });
  await shot(page, "07b-motion-events");

  // 9. Devices: a second browser is paired, then revoked from this one over the E2E channel.
  //    The gateway must return a receipt signed with the pinned key, and the revoked browser
  //    must no longer be able to open sessions.
  const ctxB = await browser.newContext({ baseURL: "http://localhost:18080" });
  const pageB = await ctxB.newPage();
  await virtualAuthenticator(pageB);
  await pageB.goto("/");
  await pageB.getByRole("button", { name: "I have an invite" }).click();
  await pageB.getByLabel("Invite token").fill(inviteToken());
  await pageB.getByLabel("Email").fill(`second-${Date.now()}@lab.invalid`);
  await pageB.getByRole("button", { name: "Create passkey" }).click();
  await expect(pageB.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await pageB.goto("/pair");
  await pageB.getByLabel("Device name shown on the gateway").fill("E2E second browser");
  await pageB.getByLabel("Pairing code").fill(pairingCode());
  await pageB.getByRole("button", { name: "Pair", exact: true }).click();
  await expect(pageB.getByText(/Paired with gw_/)).toBeVisible();

  await page.getByRole("link", { name: "Devices" }).click();
  await expect(page.getByTestId("gw-devices")).toContainText("this browser", { timeout: 60_000 });
  const myId = (await page.getByTestId("my-device-id").innerText()).trim();
  const rowB = page.getByTestId("gw-devices").locator("li", { hasText: "E2E second browser" }).filter({ hasNot: page.getByText("revoked", { exact: true }) }).last();
  page.once("dialog", (d) => d.accept());
  await rowB.getByRole("button", { name: "Revoke" }).click();
  await expect(page.getByText("confirmed by gateway")).toBeVisible({ timeout: 30_000 });
  await shot(page, "08-devices");

  // The revoked browser gets no video any more.
  await pageB.goto("/live");
  await expect(pageB.getByText(/forbidden|unauthorized|answer rejected|rpc|failed/i).first()).toBeVisible({ timeout: 90_000 });
  await expect(pageB.locator('[data-e2e="1"]')).toHaveCount(0);
  await ctxB.close();

  // 10. Security log (gateway events end to end; cloud audit is owner-only)
  await page.getByRole("link", { name: "Security log" }).click();
  await expect(page.getByTestId("gw-security")).toContainText("pairing_completed", { timeout: 60_000 });
  await shot(page, "09-security-log");

  // 11. Gateway status
  await page.getByRole("link", { name: "Gateway", exact: true }).click();
  await expect(page.getByText("Upstream camera streams")).toBeVisible();
  await page.waitForTimeout(6000);
  await shot(page, "10-gateway-status");

  // 12. Light theme (persisted)
  await page.getByRole("link", { name: "Settings" }).click();
  await page.getByRole("button", { name: "Light" }).click();
  await expect(page.locator("html")).not.toHaveClass(/dark/);
  await page.getByRole("link", { name: "Dashboard" }).click();
  await expect(page.getByText(/^\d+\/\d+$/).first()).toBeVisible({ timeout: 60_000 });
  await shot(page, "11-dashboard-light");
  await page.reload();
  await expect(page.locator("html")).not.toHaveClass(/dark/);
  await page.getByRole("link", { name: "Live" }).click();
  await page.getByRole("button", { name: "4", exact: true }).click();
  await waitTiles(page, 4);
  await page.waitForTimeout(2000);
  await shot(page, "12-live-4-light");

  // 13. Phone-sized viewport
  await page.setViewportSize({ width: 390, height: 844 });
  await page.waitForTimeout(1500);
  await shot(page, "13-live-mobile");
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/settings");
  await page.getByRole("button", { name: "Dark" }).click();

  // 14. A tampered answer (cloud MITM) must be rejected and never shown as verified
  let tampered = 0;
  await page.route("**/api/gateways/*/signal", async (route) => {
    const req = route.request().postDataJSON();
    const offer = JSON.parse(Buffer.from(req.env.payload, "base64url").toString("utf8"));
    if (offer.mode !== "live") return route.continue(); // keep the control channel intact
    tampered++;
    const res = await route.fetch();
    const body = await res.json();
    if (body?.env?.payload) {
      const raw = Buffer.from(body.env.payload, "base64url").toString("utf8").replace("a=fingerprint:sha-256 ", "a=fingerprint:sha-256 00:");
      body.env.payload = Buffer.from(raw, "utf8").toString("base64url");
    }
    await route.fulfill({ response: res, json: body });
  });
  await page.goto("/live");
  await page.getByRole("button", { name: "1", exact: true }).click();
  const t = page.locator('[data-testid^="tile-"]').first();
  await expect(t).toContainText(/answer rejected/, { timeout: 60_000 });
  await expect(t).toHaveAttribute("data-e2e", "0");
  await shot(page, "14-tampered-answer-rejected");
  await page.unroute("**/api/gateways/*/signal");
  expect(tampered).toBeGreaterThan(0);

  expect(cspErrors, cspErrors.join("\n")).toEqual([]);

  // Cleanup: remove this test browser from the gateway ACL via the local gateway CLI.
  expect(myId).toMatch(/^dev_[a-z2-7]{32}$/);
  sh("docker", ["compose", "exec", "-T", "gateway-sim", "gateway", "devices", "revoke", myId]);
});
