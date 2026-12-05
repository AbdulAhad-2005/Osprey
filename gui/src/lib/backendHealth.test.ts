import { afterEach, describe, expect, it, vi } from "vitest";
import { getHealth } from "./api";

afterEach(() => vi.unstubAllGlobals());

describe("backend health", () => {
  it.each([200, 503])("reads backend identity on HTTP %i", async (status) => {
    const health = { ready: status === 200, version: "0.1.0", api_contract_version: 1 };
    const fetch = vi.fn().mockResolvedValue(Response.json(health, { status }));
    vi.stubGlobal("fetch", fetch);

    await expect(getHealth()).resolves.toEqual(health);
    expect(fetch).toHaveBeenCalledWith(expect.stringMatching(/\/health$/), expect.objectContaining({ cache: "no-store" }));
  });

  it("rejects an unavailable proxy without a backend health payload", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ detail: "Proxy unavailable" }, { status: 503 })));
    await expect(getHealth()).rejects.toThrow("Invalid backend health response");
  });

  it("rejects transport failures", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("fetch failed")));
    await expect(getHealth()).rejects.toThrow("fetch failed");
  });
});
