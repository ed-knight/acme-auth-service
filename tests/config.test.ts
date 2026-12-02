import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.js";

const VALID = {
  JWT_SECRET: "a".repeat(32),
  REFRESH_SECRET: "b".repeat(32),
};

describe("loadConfig", () => {
  it("accepts a complete configuration", () => {
    expect(loadConfig(VALID).refreshSecret).toBe(VALID.REFRESH_SECRET);
  });

  it("refuses to start without REFRESH_SECRET", () => {
    expect(() => loadConfig({ JWT_SECRET: VALID.JWT_SECRET })).toThrow(/REFRESH_SECRET/);
  });

  it("refuses an empty or short REFRESH_SECRET", () => {
    expect(() => loadConfig({ ...VALID, REFRESH_SECRET: "" })).toThrow(/REFRESH_SECRET/);
    expect(() => loadConfig({ ...VALID, REFRESH_SECRET: "dev-secret" })).toThrow(/REFRESH_SECRET/);
  });
});
