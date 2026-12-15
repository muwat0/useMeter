import { describe, expect, it } from "bun:test";
import { createDefaultRegistry } from "../src/core/providers/registry";
import {
  findCatalogEntry,
  getDisabledProviderReason,
  getProviderCatalog,
  isProviderDisabled,
  PROVIDER_CATALOG,
  type ProviderCatalogEntry,
  type ProviderSupportTier,
} from "../src/core/providers/catalog";
import { PollerEngine } from "../src/core/poller/poller";
import { StorageVault } from "../src/core/storage/vault";
import { createServer } from "../src/server/app";

interface ProviderCatalogResponse {
  success: boolean;
  providers: readonly ProviderCatalogEntry[];
}

describe("Provider catalog", () => {
  it("matches every enabled adapter registered by createDefaultRegistry and marks disabled providers", () => {
    const registry = createDefaultRegistry();
    const catalogIds = getProviderCatalog().map(entry => entry.id).sort();
    const enabledCatalogIds = getProviderCatalog()
      .filter(entry => !entry.disabled)
      .map(entry => entry.id)
      .sort();
    const disabledCatalogIds = getProviderCatalog()
      .filter(entry => entry.disabled)
      .map(entry => entry.id)
      .sort();
    const adapterIds = registry.all().map(adapter => adapter.id).sort();

    expect(PROVIDER_CATALOG).toHaveLength(17);
    expect(new Set(catalogIds).size).toBe(17);
    expect(disabledCatalogIds).toEqual(["antigravity", "google-gemini-cli"]);
    expect(enabledCatalogIds).toHaveLength(15);
    expect(adapterIds).toHaveLength(15);
    expect(enabledCatalogIds).toEqual(adapterIds);
  });

  it("reports the exact evidence-tier distribution", () => {
    const counts: Record<ProviderSupportTier, number> = {
      live_verified: 0,
      connection_verified: 0,
      synthetic_only: 0,
    };
    for (const entry of PROVIDER_CATALOG) counts[entry.supportTier] += 1;

    expect(counts).toEqual({ live_verified: 5, connection_verified: 1, synthetic_only: 11 });
    expect(findCatalogEntry("openrouter")?.supportTier).toBe("live_verified");
    expect(findCatalogEntry("openrouter")?.authModes).toEqual(["oauth_callback", "api_key"]);
    expect(PROVIDER_CATALOG
      .filter(entry => entry.supportTier === "live_verified")
      .map(entry => entry.id)
      .sort()).toEqual(["cursor", "github-copilot", "openai-codex", "openrouter", "xai-oauth"]);
    expect(PROVIDER_CATALOG
      .filter(entry => entry.supportTier === "connection_verified")
      .map(entry => entry.id)).toEqual(["kimi-code"]);
  });

  it("resolves every registry alias to its canonical catalog entry and respects disabled status", () => {
    const registry = createDefaultRegistry();

    const entries: readonly ProviderCatalogEntry[] = PROVIDER_CATALOG;
    for (const entry of entries) {
      expect(findCatalogEntry(entry.id)).toBe(entry);
      expect(isProviderDisabled(entry.id)).toBe(Boolean(entry.disabled));
      for (const alias of entry.aliases) {
        expect(findCatalogEntry(alias)).toBe(entry);
        expect(isProviderDisabled(alias)).toBe(Boolean(entry.disabled));
        if (entry.disabled) {
          expect(registry.find(alias)).toBeUndefined();
        } else {
          expect(registry.find(alias)?.id).toBe(entry.id);
        }
      }
      if (entry.disabled) {
        expect(registry.find(entry.id)).toBeUndefined();
        expect(getDisabledProviderReason(entry.id, "en")).toBeTruthy();
        expect(getDisabledProviderReason(entry.id, "tr")).toBeTruthy();
      } else {
        expect(registry.find(entry.id)?.id).toBe(entry.id);
        expect(getDisabledProviderReason(entry.id, "en")).toBeUndefined();
      }
    }
    expect(isProviderDisabled("antigravity")).toBe(true);
    expect(isProviderDisabled("google-antigravity")).toBe(true);
    expect(isProviderDisabled("google")).toBe(true);
    expect(isProviderDisabled("gemini")).toBe(true);
    expect(isProviderDisabled("google-gemini-cli")).toBe(true);
    expect(isProviderDisabled("gemini-cli")).toBe(true);
    expect(isProviderDisabled("openrouter")).toBe(false);
    expect(findCatalogEntry("  COPILOT ")).toBe(findCatalogEntry("github-copilot"));
    expect(findCatalogEntry("unregistered-provider")).toBeUndefined();
  });

  it("serves the canonical matrix publicly without credential fields", async () => {
    const vault = new StorageVault(":memory:");
    const registry = createDefaultRegistry();
    const poller = new PollerEngine(vault, registry, { minProviderIntervalMs: 0 });
    const app = createServer(vault, poller, registry);

    try {
      const response = await app.request("/api/providers/catalog");
      expect(response.status).toBe(200);
      const body = await response.json() as ProviderCatalogResponse;
      expect(body).toEqual({ success: true, providers: PROVIDER_CATALOG });
      expect(body.success).toBe(true);
      expect(body.providers).toHaveLength(17);
      const antigravity = body.providers.find(p => p.id === "antigravity");
      const geminiCli = body.providers.find(p => p.id === "google-gemini-cli");
      expect(antigravity?.disabled).toBe(true);
      expect(antigravity?.disabledReason).toBeTruthy();
      expect(geminiCli?.disabled).toBe(true);
      expect(geminiCli?.disabledReason).toBeTruthy();
      for (const provider of body.providers) {
        expect(provider).not.toHaveProperty("secret");
        expect(provider).not.toHaveProperty("token");
        expect(provider).not.toHaveProperty("refreshToken");
        expect(provider).not.toHaveProperty("clientSecret");
      }
    } finally {
      vault.close();
    }
  });
});
