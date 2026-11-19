import { defineConfig } from "@playwright/test";

const PORT = 9479;
export const TOKEN = "e2e-token-0123456789abcdef";
export const HUB_PORT = 9481;
export const HUB_TOKEN = "e2e-hub-token-0123456789abcdef";

// Runs against the real binary serving replayed sample logs: `make build-ui` first.
export default defineConfig({
  testDir: "e2e",
  timeout: 30_000,
  retries: process.env.CI ? 1 : 0,
  use: { baseURL: `http://127.0.0.1:${PORT}`, trace: "retain-on-failure" },
  webServer: [
    {
      command: `./bin/warden replay -c testdata/dev.yaml --now 2026-11-18T12:00:00Z --serve 127.0.0.1:${PORT} testdata/auth.log testdata/access.log:nginx testdata/auth-repeat.log:sshd`,
      cwd: "..",
      url: `http://127.0.0.1:${PORT}/api/session`,
      env: { WARDEN_WEB_TOKEN: TOKEN },
      reuseExistingServer: false,
      timeout: 60_000,
    },
    // warden-hub's fleet view over two replayed hosts (fleet.spec.ts).
    {
      command: "scripts/e2e-hub.sh",
      cwd: "..",
      url: `http://127.0.0.1:${HUB_PORT}/api/session`,
      env: { WARDEN_HUB_TOKEN: HUB_TOKEN, HUB_PORT: String(HUB_PORT) },
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
