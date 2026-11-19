import { expect, type Page, test } from "@playwright/test";
import { TOKEN } from "../playwright.config";

async function login(page: Page) {
  await page.goto("/");
  await page.getByLabel("Login token").fill(TOKEN);
  await page.getByRole("button", { name: "Sign in" }).click();
  // The agent runs in testdata/dev.yaml, so the home page is its inbox.
  await expect(page.getByRole("heading", { name: "Inbox" })).toBeVisible();
}

test("rejects a wrong token", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Login token").fill("definitely-not-the-token");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText("wrong token");
});

test("live page shows replayed activity", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Live", exact: true }).click();
  await expect(page.getByRole("img", { name: /Events over time: 67 events/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Top sources" })).toBeVisible();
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
  await expect(page.getByRole("region", { name: /Active bans/ }).getByRole("link", { name: target })).toBeVisible();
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

test("label an incident; the label is stored with the dashboard as actor", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Incidents", exact: true }).click();
  await page.getByRole("row").filter({ hasText: "ssh-bruteforce" }).first().click();
  await page.getByRole("button", { name: "Malicious" }).click();
  await expect(page.getByText(/Marked malicious by web/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Malicious" })).toHaveAttribute("aria-pressed", "true");
  // The newest label counts.
  await page.getByRole("button", { name: "Benign" }).click();
  await expect(page.getByText(/Marked benign by web/)).toBeVisible();
  const id = page.url().split("/").pop() ?? "";
  const resp = await page.request.get(`/api/v1/labels?incident=${id}`);
  expect(resp.ok()).toBeTruthy();
  const labels = (await resp.json()) as { label: string; actor: string }[];
  expect(labels.map((l) => `${l.label}/${l.actor}`)).toEqual(["benign/web", "malicious/web"]);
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

test("a drafted rule is simulated, reviewed and loaded", async ({ page }) => {
  await login(page);
  await page.getByRole("button", { name: /Ask warden/ }).click();
  const panel = page.getByRole("complementary", { name: "Ask warden" });
  await panel.getByRole("button", { name: "New conversation" }).click();
  await panel.getByLabel("Message").fill("draft a rule for faster ssh brute force detection");
  await panel.getByLabel("Message").press("Enter");
  await expect(panel.getByTestId("draft-card")).toContainText("offline-ssh-fail-fast");
  await expect(panel.getByTestId("draft-card")).toContainText("awaiting review");

  await page.getByRole("link", { name: /^Rules/ }).click();
  const main = page.getByRole("main");
  const draft = main.getByTestId("draft-card").filter({ hasText: "offline-ssh-fail-fast" });
  await expect(draft.getByTestId("simulation")).toContainText("Would have fired");
  // 10.0.0.5 brute-forces in the sample logs but is in never_touch.
  await expect(draft.getByTestId("simulation")).toContainText("refuse");
  await expect(draft).toContainText("starts in monitor mode");
  await draft.getByRole("button", { name: "Approve and load rule" }).click();
  await expect(main.getByText("Drafts awaiting review")).toHaveCount(0);
  const row = main.getByRole("button", { name: /offline-ssh-fail-fast/ });
  await expect(row).toBeVisible();

  // Approved drafts start in monitor; only the operator promotes them.
  await row.click();
  const controls = main.getByTestId("approved-draft");
  await expect(controls).toContainText("monitor mode");
  await controls.getByRole("button", { name: "Promote: let it act" }).click();
  await expect(controls).toContainText("enforcing");
  await controls.getByRole("button", { name: "Back to monitor" }).click();
  await expect(controls).toContainText("monitor mode");
});

test("simulate a hand-written rule without saving it", async ({ page }) => {
  await login(page);
  await page.goto("/rules");
  const editor = page.getByRole("region", { name: "Try a new rule" });
  await editor.getByLabel("Rule YAML").fill("id: bad id\nmatch: {kind: auth.fail}\ngroup_by: src_ip\ncount: 2\nwindow: 5m\n");
  await editor.getByRole("button", { name: "Simulate" }).click();
  await expect(editor.getByRole("alert")).toContainText("lowercase");
  await editor.getByLabel("Rule YAML").fill("id: two-fails\nmatch: {kind: auth.fail}\ngroup_by: src_ip\ncount: 2\nwindow: 5m\nseverity: low\n");
  await editor.getByRole("button", { name: "Simulate" }).click();
  await expect(editor.getByTestId("simulation")).toContainText("Would have fired");
  await expect(page.getByText("Drafts awaiting review")).toHaveCount(0);
});

test("a watch created from chat shows on the live page with notifications off", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Live", exact: true }).click();
  await page.getByRole("button", { name: /Ask warden/ }).click();
  const panel = page.getByRole("complementary", { name: "Ask warden" });
  await panel.getByRole("button", { name: "New conversation" }).click();
  await panel.getByLabel("Message").fill("watch failed logins for me");
  await panel.getByLabel("Message").press("Enter");
  await expect(panel.getByTestId("watch-row")).toContainText("Failed logins");
  const row = page.getByRole("main").getByTestId("watch-row").filter({ hasText: "Failed logins" });
  await expect(row).toContainText("/ 5");
  const bell = row.getByRole("button", { pressed: false }).first();
  await expect(bell).toHaveAttribute("title", /Notifications off/);
});

test("the map places sources and marks blocked ones", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Live", exact: true }).click();
  const map = page.getByRole("region", { name: /Map of \d+ source addresses/ });
  await expect(map).toBeVisible();
  // The replayed SSH brute-forcer is blocked; the demo GeoIP database puts it in São Paulo.
  await expect(map.getByRole("button", { name: /São Paulo.*blocked/ })).toBeVisible();
  await map.getByRole("button", { name: /Singapore/ }).click();
  await expect(page).toHaveURL(/\/ips\/198\.51\.100\.99$/);
  await expect(page.getByText("Singapore, Singapore")).toBeVisible();
});

test("incident table sorts by column", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Incidents", exact: true }).click();
  const header = page.getByRole("columnheader", { name: "Source" });
  await header.getByRole("button").click();
  await expect(header).toHaveAttribute("aria-sort", "ascending");
  const first = page.getByRole("row").nth(1);
  await expect(first).toContainText("10.0.0.5");
  await header.getByRole("button").click();
  await expect(header).toHaveAttribute("aria-sort", "descending");
  await expect(page.getByRole("row").nth(1)).not.toContainText("10.0.0.5");
});

test("stop cancels a chat answer on the server", async ({ page, request }) => {
  await login(page);
  // Nothing is running, so the endpoint reports that rather than failing.
  const conv = await (await page.request.post("/api/v1/chat/conversations")).json();
  const resp = await page.request.post(`/api/v1/chat/conversations/${conv.id}/cancel`);
  expect(resp.status()).toBe(200);
  expect(await resp.json()).toEqual({ cancelled: false });
  expect((await request.post(`/api/v1/chat/conversations/${conv.id}/cancel`)).status()).toBe(401);
});

test("the agent investigates; dismissing its case as wrong labels the assessment", async ({ page }) => {
  await login(page);
  const incs = (await (await page.request.get("/api/v1/incidents?limit=50")).json()) as { id: string; key: string }[];
  const inc = incs.find((i) => i.key === "src_ip:198.51.100.23");
  expect(inc).toBeTruthy();
  const run = await page.request.post("/api/v1/agent/run", { data: { job: "investigate", ref: inc?.id } });
  expect(((await run.json()) as { status: string }).status).toBe("done");
  await page.reload();
  const item = page.getByTestId("inbox-item").filter({ hasText: `incident ${inc?.id}` });
  await expect(item).toBeVisible();
  await item.getByRole("button", { name: "wrong" }).click();
  await expect(item).toHaveCount(0);
  const ds = (await (await page.request.get(`/api/v1/decision-log?incident=${inc?.id}`)).json()) as {
    by: string;
    labels: { label: string; actor: string }[];
  }[];
  expect(ds[0]?.by).toBe("agent:investigate");
  // Labels on the incident itself (another test marks it) come along too.
  expect(ds[0]?.labels.map((l) => `${l.label}/${l.actor}`)).toContain("reject/web");
  await page.getByRole("link", { name: "Agent activity" }).first().click();
  await expect(page.getByRole("heading", { name: "Agent activity" })).toBeVisible();
  await expect(page.getByText("submit_assessment").first()).toBeVisible();
});
