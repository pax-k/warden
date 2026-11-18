import { expect, type Page, test } from "@playwright/test";
import { TOKEN } from "../playwright.config";

async function login(page: Page) {
  await page.goto("/");
  await page.getByLabel("Login token").fill(TOKEN);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Live" })).toBeVisible();
}

test("rejects a wrong token", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Login token").fill("definitely-not-the-token");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText("wrong token");
});

test("live page shows replayed activity", async ({ page }) => {
  await login(page);
  await expect(page.getByRole("img", { name: /Events over time: 67 events/ })).toBeVisible();
  await expect(page.getByText("Top sources (24h)")).toBeVisible();
  await expect(page.getByRole("link", { name: "198.51.100.99" }).first()).toBeVisible();
});

test("approve a pending proposal", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: /Approvals & bans/ }).click();
  const card = page.getByTestId("action-card").filter({ hasText: "pending" }).first();
  await expect(card).toBeVisible();
  const target = await card.getByRole("link").first().innerText();
  await card.getByRole("button", { name: /Approve/ }).click();
  // The proposal leaves the queue and the address shows up as banned.
  await expect(page.getByTestId("action-card").filter({ hasText: "pending" }).filter({ hasText: target })).toHaveCount(0);
  await expect(page.locator("section", { hasText: "Active bans" }).getByRole("link", { name: target })).toBeVisible();
});

test("incident detail and address page", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Incidents", exact: true }).click();
  await page.getByRole("row").filter({ hasText: "ssh-bruteforce" }).first().click();
  await expect(page.getByText(/Signals \(\d+\)/)).toBeVisible();
  await expect(page.getByText("Failed password").first()).toBeVisible();
  await page.goto("/ips/10.0.0.5");
  await expect(page.getByText("In never_touch: warden will never block")).toBeVisible();
});

test("event search filters and keeps state in the URL", async ({ page }) => {
  await login(page);
  await page.goto("/events?since=7d");
  await page.getByLabel("Search raw log text").fill("wp-login");
  await page.getByRole("button", { name: "Search" }).click();
  await expect(page).toHaveURL(/q=wp-login/);
  await expect(page.getByText("wp-login.php").first()).toBeVisible();
  await expect(page.getByText("Failed password")).toHaveCount(0);
});

test("the API is closed without a session", async ({ request }) => {
  const resp = await request.get("/api/v1/status");
  expect(resp.status()).toBe(401);
});

test("chat answers through the tool loop and proposals need approval", async ({ page }) => {
  await login(page);
  await page.getByRole("button", { name: /Ask warden/ }).click();
  const panel = page.getByRole("complementary", { name: "Ask warden" });
  await panel.getByRole("button", { name: "What happened in the last 24 hours?" }).click();
  await expect(panel.getByText("Checked status")).toBeVisible();
  await expect(panel.getByTestId("chat-answer").last()).toContainText("Policy mode is enforce");
  // Addresses in the answer link to their pages.
  await expect(panel.getByTestId("chat-answer").last().getByRole("link", { name: "198.51.100.99" })).toBeVisible();

  await panel.getByLabel("Message").fill("please block 203.0.113.99");
  await panel.getByLabel("Message").press("Enter");
  const card = panel.getByTestId("action-card");
  await expect(card).toContainText("203.0.113.99");
  await expect(card).toContainText("pending");
  await expect(card).toContainText("Chat agent");
  await card.getByRole("button", { name: /Approve/ }).click();
  await expect(card).toContainText("blocked");

  // The conversation survives a reload.
  await page.reload();
  await page.getByRole("button", { name: /Ask warden/ }).click();
  await expect(page.getByRole("complementary", { name: "Ask warden" }).getByText("please block 203.0.113.99")).toBeVisible();
});
