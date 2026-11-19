import { expect, test } from "@playwright/test";
import { HUB_PORT, HUB_TOKEN } from "../playwright.config";

// warden-hub serves the dashboard in hub mode (W3), over the batches two
// replayed hosts' exporter.http would send (scripts/e2e-hub.sh).
test.use({ baseURL: `http://127.0.0.1:${HUB_PORT}` });

test("fleet view: both hosts, their incidents, and a shared ban pending on host 2", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Login token").fill(HUB_TOKEN);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Fleet: acme" })).toBeVisible();

  const host1 = page.getByRole("region", { name: "host-1 open incidents" });
  await expect(host1.getByRole("listitem")).toHaveCount(5);
  await expect(page.getByRole("region", { name: "host-1 bans in force" })).toContainText("198.51.100.99");

  // host-1's operator approved 198.51.100.99; host-2 holds it for its own operator.
  const pending = page.getByRole("region", { name: "host-2 shared bans waiting here" });
  await expect(pending).toContainText("198.51.100.99");
  await expect(pending).toContainText("from host-1");
  await expect(page.getByRole("region", { name: "host-1 shared bans waiting here" })).toContainText("None");

  // Read only, and only the fleet: no approve buttons, no host pages.
  await expect(page.getByRole("button", { name: /Approve|Reject|Unban/ })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Live", exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: /Open its dashboard/ })).toHaveAttribute(
    "href",
    "http://127.0.0.1:9479/",
  );
});
