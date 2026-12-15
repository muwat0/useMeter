import { describe, expect, it } from "bun:test";
import { StorageVault } from "../src/core/storage/vault";
import { PollerEngine } from "../src/core/poller/poller";
import { ProviderRegistry } from "../src/core/providers/registry";
import type { ProviderAdapter } from "../src/core/providers/adapter";
import { AuthService } from "../src/core/auth/auth";
import { createServer } from "../src/server/app";
import type { UsageReport } from "../src/types";

const GOOGLE_ENV_KEYS = [
  "NODE_ENV",
  "GOOGLE_OAUTH_CLIENT_ID",
  "GOOGLE_OAUTH_CLIENT_SECRET",
  "GOOGLE_OAUTH_REDIRECT_URI",
  "USAGE_MASTER_KEY",
] as const;

type GoogleEnvSnapshot = Partial<Record<(typeof GOOGLE_ENV_KEYS)[number], string>>;

function snapshotGoogleEnv(): GoogleEnvSnapshot {
  const snapshot: GoogleEnvSnapshot = {};
  for (const key of GOOGLE_ENV_KEYS) snapshot[key] = process.env[key];
  return snapshot;
}

function restoreGoogleEnv(snapshot: GoogleEnvSnapshot): void {
  for (const key of GOOGLE_ENV_KEYS) {
    const value = snapshot[key];
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
}

const dummyGoogleAdapter: ProviderAdapter = {
  id: "antigravity",
  supports: provider => provider === "antigravity",
  async fetchUsage(credential): Promise<UsageReport> {
    throw new Error(`Disabled provider adapter must not be called for ${credential.provider}`);
  },
};

function setup() {
  const vault = new StorageVault(":memory:");
  const registry = new ProviderRegistry();
  registry.register(dummyGoogleAdapter);
  const poller = new PollerEngine(vault, registry, { minProviderIntervalMs: 0 });
  const auth = new AuthService(vault);
  const app = createServer(vault, poller, registry, auth);
  return { vault, auth, app };
}

async function register(auth: AuthService, email: string): Promise<{ id: string; cookie: string }> {
  const result = await auth.register(email, "Password12345678!");
  if (!result.success) throw new Error("Test user registration failed");
  return {
    id: result.data.user.id,
    cookie: `usage_session=${encodeURIComponent(result.data.token)}`,
  };
}

describe("Disabled Google / Antigravity OAuth routes", () => {
  it("rejects POST /api/oauth/google/initiate with 401 anonymous and 403 PROVIDER_DISABLED authenticated without outbound fetch", async () => {
    const env = snapshotGoogleEnv();
    const originalFetch = globalThis.fetch;
    let fetchCalls = 0;
    globalThis.fetch = (async (): Promise<Response> => {
      fetchCalls++;
      throw new Error("Disabled Google OAuth route must not invoke fetch");
    }) as unknown as typeof fetch;

    const { vault, auth, app } = setup();
    try {
      const anonRes = await app.request("/api/oauth/google/initiate", { method: "POST" });
      expect(anonRes.status).toBe(401);

      const user = await register(auth, "google-disabled-init@example.test");

      const devRes = await app.request("/api/oauth/google/initiate", {
        method: "POST",
        headers: { Cookie: user.cookie },
      });
      expect(devRes.status).toBe(403);
      expect(await devRes.json()).toMatchObject({
        success: false,
        errorCode: "PROVIDER_DISABLED",
      });

      process.env["NODE_ENV"] = "production";
      process.env["USAGE_MASTER_KEY"] = "disabled-google-oauth-test-master-key";
      process.env["GOOGLE_OAUTH_CLIENT_ID"] = "custom-client.apps.googleusercontent.com";
      process.env["GOOGLE_OAUTH_CLIENT_SECRET"] = "custom-client-secret";
      process.env["GOOGLE_OAUTH_REDIRECT_URI"] = "https://usemeter.example.com/api/oauth/google/callback";

      const prodRes = await app.request("/api/oauth/google/initiate", {
        method: "POST",
        headers: { Cookie: user.cookie },
      });
      expect(prodRes.status).toBe(403);
      expect(await prodRes.json()).toMatchObject({
        success: false,
        errorCode: "PROVIDER_DISABLED",
      });

      expect(fetchCalls).toBe(0);
      expect(vault.listCredentials(user.id)).toHaveLength(0);
    } finally {
      globalThis.fetch = originalFetch;
      vault.close();
      restoreGoogleEnv(env);
    }
  });

  it("rejects GET /api/oauth/google/callback with 403 HTML without reflecting query params or calling fetch", async () => {
    const originalFetch = globalThis.fetch;
    let fetchCalls = 0;
    globalThis.fetch = (async (): Promise<Response> => {
      fetchCalls++;
      throw new Error("Disabled Google callback must not invoke fetch");
    }) as unknown as typeof fetch;

    const { vault, auth, app } = setup();
    try {
      const user = await register(auth, "google-disabled-cb@example.test");
      const query = new URLSearchParams({
        code: "synthetic-secret-code-<script>alert(1)</script>",
        state: "synthetic-state-value",
        error: "access_denied",
      });
      const res = await app.request(`/api/oauth/google/callback?${query.toString()}`);
      expect(res.status).toBe(403);
      const html = await res.text();
      expect(html).toContain("Antigravity Disabled");
      expect(html).not.toContain("synthetic-secret-code");
      expect(html).not.toContain("synthetic-state-value");
      expect(html).not.toContain("<script>alert(1)</script>");
      expect(fetchCalls).toBe(0);
      expect(vault.listCredentials(user.id)).toHaveLength(0);
      expect(vault.getLatestUsage(user.id)).toHaveLength(0);
    } finally {
      globalThis.fetch = originalFetch;
      vault.close();
    }
  });
});
