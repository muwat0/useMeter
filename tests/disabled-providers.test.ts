import { describe, expect, it } from "bun:test";
import { AuthService } from "../src/core/auth/auth";
import { PollerEngine } from "../src/core/poller/poller";
import type { ProviderAdapter } from "../src/core/providers/adapter";
import { ProviderRegistry } from "../src/core/providers/registry";
import { StorageVault } from "../src/core/storage/vault";
import { createServer } from "../src/server/app";
import { RateLimiter } from "../src/server/security";
import type { StoredCredential, UsageReport } from "../src/types";

const DISABLED_PROVIDERS_AND_ALIASES = [
  "antigravity",
  "google-antigravity",
  "google",
  "gemini",
  "google-gemini-cli",
  "gemini-cli",
] as const;

function makeTrackingRegistry() {
  const calls: Array<{ provider: string; credentialId: string }> = [];
  const registry = new ProviderRegistry();

  const makeMockAdapter = (id: string, matcher: (provider: string) => boolean): ProviderAdapter => ({
    id,
    supports: matcher,
    async fetchUsage(credential: StoredCredential): Promise<UsageReport> {
      calls.push({ provider: credential.provider, credentialId: credential.id });
      return {
        ownerId: credential.ownerId,
        provider: credential.provider,
        credentialId: credential.id,
        accountLabel: credential.accountLabel,
        fetchedAt: Date.now(),
        limits: [
          {
            id: "balance",
            label: "Balance",
            amount: { unit: "usd", remaining: 12.5 },
            status: "ok",
          },
        ],
        health: "healthy",
        stale: false,
        source: "live",
      };
    },
  });

  // Intentionally register mock adapters even for disabled providers to prove defense-in-depth blocking.
  registry.register(makeMockAdapter("antigravity", p =>
    ["antigravity", "google-antigravity", "google", "gemini"].includes(p.toLowerCase()),
  ));
  registry.register(makeMockAdapter("google-gemini-cli", p =>
    ["google-gemini-cli", "gemini-cli"].includes(p.toLowerCase()),
  ));
  registry.register(makeMockAdapter("openrouter", p => p.toLowerCase() === "openrouter"));

  return { registry, calls };
}

async function registerUser(auth: AuthService, email: string) {
  const result = await auth.register(email, "Password12345678!");
  if (!result.success) throw new Error("Failed to register test user");
  return {
    id: result.data.user.id,
    cookie: `usage_session=${encodeURIComponent(result.data.token)}`,
  };
}

describe("Disabled Antigravity and Google Gemini CLI enforcement", () => {
  it("blocks POST /api/credentials and PollerEngine.validateAndSaveCredential for all disabled IDs and aliases", async () => {
    const originalFetch = globalThis.fetch;
    let fetchCalls = 0;
    globalThis.fetch = (async (): Promise<Response> => {
      fetchCalls++;
      throw new Error("Disabled provider path must not invoke fetch");
    }) as unknown as typeof fetch;

    const vault = new StorageVault(":memory:");
    const { registry, calls } = makeTrackingRegistry();
    const poller = new PollerEngine(vault, registry, { minProviderIntervalMs: 0 });
    const auth = new AuthService(vault);
    let rateLimitNow = 1_700_000_000_000;
    const rateLimiter = new RateLimiter({ now: () => rateLimitNow });
    const app = createServer(vault, poller, registry, auth, { rateLimiter });

    try {
      const owner = await registerUser(auth, "disabled-manual-add@example.test");

      for (const provider of DISABLED_PROVIDERS_AND_ALIASES) {
        const res = await app.request("/api/credentials", {
          method: "POST",
          headers: { Cookie: owner.cookie, "Content-Type": "application/json" },
          body: JSON.stringify({
            provider,
            accountLabel: `Account ${provider}`,
            credentialType: "oauth",
            secret: "synthetic-token",
          }),
        });
        expect(res.status).toBe(403);
        expect(await res.json()).toMatchObject({
          success: false,
          errorCode: "PROVIDER_DISABLED",
        });

        await expect(
          poller.validateAndSaveCredential(owner.id, {
            ownerId: owner.id,
            provider,
            accountLabel: `Direct ${provider}`,
            credentialType: "oauth",
            secret: "synthetic-token",
          }, "replace"),
        ).rejects.toThrow(/disabled/i);
      }

      expect(vault.listCredentials(owner.id)).toHaveLength(0);
      expect(calls).toHaveLength(0);
      expect(fetchCalls).toBe(0);
    } finally {
      globalThis.fetch = originalFetch;
      poller.stop();
      vault.close();
    }
  });

  it("blocks OAuth initiation endpoints for disabled providers across anonymous and authenticated callers", async () => {
    const vault = new StorageVault(":memory:");
    const { registry } = makeTrackingRegistry();
    const poller = new PollerEngine(vault, registry, { minProviderIntervalMs: 0 });
    const auth = new AuthService(vault);
    const app = createServer(vault, poller, registry, auth);

    try {
      for (const endpoint of ["/api/oauth/google/initiate", "/api/oauth/gemini-cli/initiate"]) {
        const anonRes = await app.request(endpoint, { method: "POST" });
        expect(anonRes.status).toBe(401);
      }

      const owner = await registerUser(auth, "disabled-oauth-init@example.test");
      for (const endpoint of ["/api/oauth/google/initiate", "/api/oauth/gemini-cli/initiate"]) {
        const authRes = await app.request(endpoint, {
          method: "POST",
          headers: { Cookie: owner.cookie },
        });
        expect(authRes.status).toBe(403);
        expect(await authRes.json()).toMatchObject({
          success: false,
          errorCode: "PROVIDER_DISABLED",
        });
      }
    } finally {
      poller.stop();
      vault.close();
    }
  });

  it("skips pre-existing disabled credentials during polling while preserving snapshots, listing, deletion, and active providers", async () => {
    const originalFetch = globalThis.fetch;
    let fetchCalls = 0;
    globalThis.fetch = (async (): Promise<Response> => {
      fetchCalls++;
      throw new Error("Polling disabled providers must not invoke fetch");
    }) as unknown as typeof fetch;

    const vault = new StorageVault(":memory:");
    const { registry, calls } = makeTrackingRegistry();
    const poller = new PollerEngine(vault, registry, { minProviderIntervalMs: 0 });
    const auth = new AuthService(vault);
    let rateLimitNow = 1_700_000_000_000;
    const rateLimiter = new RateLimiter({ now: () => rateLimitNow });
    const app = createServer(vault, poller, registry, auth, { rateLimiter });

    try {
      const owner = await registerUser(auth, "legacy-disabled-owner@example.test");
      const patRes = await auth.createPersonalAccessToken(owner.id, "Disabled Provider V1 Test", 30);
      expect(patRes.success).toBe(true);
      if (!patRes.success) throw new Error("Failed to create PAT");
      const patHeader = `Bearer ${patRes.data.rawToken}`;

      // Seed legacy Antigravity, Gemini CLI, and active OpenRouter credentials + cached snapshots.
      const legacyAntigravity = vault.saveCredential(owner.id, {
        provider: "antigravity",
        accountLabel: "legacy-antigravity@example.test",
        credentialType: "oauth",
        secret: "legacy-antigravity-token",
      });
      const legacyGeminiCli = vault.saveCredential(owner.id, {
        provider: "google-gemini-cli",
        accountLabel: "legacy-gemini@example.test",
        credentialType: "oauth",
        secret: "legacy-gemini-token",
      });
      const activeOpenRouter = vault.saveCredential(owner.id, {
        provider: "openrouter",
        accountLabel: "active-openrouter",
        credentialType: "api_key",
        secret: "sk-or-active",
      });

      const snapshotTimestamp = Date.now() - 60_000;
      const cachedAntigravityReport: UsageReport = {
        ownerId: owner.id,
        provider: "antigravity",
        credentialId: legacyAntigravity.id,
        accountLabel: legacyAntigravity.accountLabel,
        fetchedAt: snapshotTimestamp,
        health: "healthy",
        stale: false,
        source: "live",
        limits: [
          {
            id: "gemini_5h",
            label: "Gemini: 5-Hour Limit",
            amount: { unit: "percent", used: 25, remaining: 75 },
            status: "ok",
          },
        ],
      };
      const cachedGeminiReport: UsageReport = {
        ownerId: owner.id,
        provider: "google-gemini-cli",
        credentialId: legacyGeminiCli.id,
        accountLabel: legacyGeminiCli.accountLabel,
        fetchedAt: snapshotTimestamp,
        health: "healthy",
        stale: false,
        source: "live",
        limits: [
          {
            id: "gemini_5h",
            label: "Gemini: 5-Hour Limit",
            amount: { unit: "percent", used: 10, remaining: 90 },
            status: "ok",
          },
        ],
      };
      vault.saveUsageSnapshot(owner.id, cachedAntigravityReport);
      vault.saveUsageSnapshot(owner.id, cachedGeminiReport);

      // 1. Direct PollerEngine calls skip disabled credentials and poll active ones.
      const sweepReports = await poller.pollAll();
      expect(sweepReports.map(r => r.provider)).toEqual(["openrouter"]);
      expect(poller.getOperationalStatus().lastSweepStatus).toBe("ok");

      const userReports = await poller.pollUser(owner.id);
      expect(userReports.map(r => r.provider)).toEqual(["openrouter"]);

      expect(await poller.pollCredential(owner.id, legacyAntigravity.id)).toBeNull();
      expect(await poller.pollCredential(owner.id, legacyGeminiCli.id)).toBeNull();

      // 2. Bulk poll endpoints skip disabled credentials while polling OpenRouter.
      const bulkPollRes = await app.request("/api/poll", {
        method: "POST",
        headers: { Cookie: owner.cookie },
      });
      expect(bulkPollRes.status).toBe(200);
      const bulkJson = await bulkPollRes.json() as { success: boolean; data: Array<{ provider: string }> };
      expect(bulkJson.data.map(item => item.provider)).toEqual(["openrouter"]);

      rateLimitNow += 31_000;
      const v1PollRes = await app.request("/api/v1/poll", {
        method: "POST",
        headers: { Authorization: patHeader },
      });
      expect(v1PollRes.status).toBe(200);
      const v1Json = await v1PollRes.json() as { success: boolean; count: number; data: Array<{ provider: string }> };
      expect(v1Json.count).toBe(1);
      expect(v1Json.data.map(item => item.provider)).toEqual(["openrouter"]);

      // 3. Single-credential poll endpoint rejects disabled providers with 403 PROVIDER_DISABLED.
      for (const credId of [legacyAntigravity.id, legacyGeminiCli.id]) {
        const singlePollRes = await app.request(`/api/credentials/${encodeURIComponent(credId)}/poll`, {
          method: "POST",
          headers: { Cookie: owner.cookie },
        });
        expect(singlePollRes.status).toBe(403);
        expect(await singlePollRes.json()).toMatchObject({
          success: false,
          errorCode: "PROVIDER_DISABLED",
        });
      }

      // Zero adapter calls ever occurred for either disabled provider.
      expect(calls.every(call => call.provider === "openrouter" && call.credentialId === activeOpenRouter.id)).toBe(true);
      expect(calls).toHaveLength(4);
      expect(fetchCalls).toBe(0);

      // Cached snapshots for legacy accounts are preserved untouched.
      const antigravityHistory = vault.getSnapshotHistory(owner.id, "antigravity", 24);
      const geminiHistory = vault.getSnapshotHistory(owner.id, "google-gemini-cli", 24);
      expect(antigravityHistory).toHaveLength(1);
      expect(antigravityHistory[0]?.fetchedAt).toBe(snapshotTimestamp);
      expect(geminiHistory).toHaveLength(1);
      expect(geminiHistory[0]?.fetchedAt).toBe(snapshotTimestamp);

      // 4. Dashboard SSR and GET /api/credentials still show legacy accounts, and owners can delete them.
      const dashboardRes = await app.request("/", { headers: { Cookie: owner.cookie } });
      expect(dashboardRes.status).toBe(200);
      expect(await dashboardRes.text()).toContain("legacy-antigravity@example.test");

      const listRes = await app.request("/api/credentials", { headers: { Cookie: owner.cookie } });
      expect(listRes.status).toBe(200);
      const listJson = await listRes.json() as { data: Array<{ id: string; provider: string }> };
      expect(listJson.data.map(c => c.provider).sort()).toEqual(["antigravity", "google-gemini-cli", "openrouter"]);

      const deleteAntigravity = await app.request(`/api/credentials/${encodeURIComponent(legacyAntigravity.id)}`, {
        method: "DELETE",
        headers: { Cookie: owner.cookie },
      });
      expect(deleteAntigravity.status).toBe(200);

      const deleteGemini = await app.request(`/api/credentials/${encodeURIComponent(legacyGeminiCli.id)}`, {
        method: "DELETE",
        headers: { Cookie: owner.cookie },
      });
      expect(deleteGemini.status).toBe(200);
      expect(vault.listCredentials(owner.id).map(c => c.provider)).toEqual(["openrouter"]);
    } finally {
      globalThis.fetch = originalFetch;
      poller.stop();
      vault.close();
    }
  });

  it("ships disabled badge labels and passive attributes in the built client asset", async () => {
    const vault = new StorageVault(":memory:");
    const { registry } = makeTrackingRegistry();
    const poller = new PollerEngine(vault, registry, { minProviderIntervalMs: 0 });
    const app = createServer(vault, poller, registry);

    try {
      const jsRes = await app.request("/assets/app.js");
      expect(jsRes.status).toBe(200);
      const js = await jsRes.text();
      expect(js).toContain("Devre dışı");
      expect(js).toContain("Disabled");
      expect(js).toContain("data-provider-disabled");
      expect(js).toContain("data-provider-status");
    } finally {
      poller.stop();
      vault.close();
    }
  });
});
