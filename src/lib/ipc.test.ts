import { describe, expect, it } from "vitest";
import * as ipc from "./ipc";

describe("ipc", () => {
  it("is browser-safe: no Tauri runtime means no desktop", () => {
    expect(ipc.isDesktop()).toBe(false);
  });

  it("exposes the command bridge", () => {
    const commands = Object.entries(ipc)
      .filter(([, value]) => typeof value === "function")
      .map(([name]) => name)
      .sort();
    expect(commands.length).toBeGreaterThan(0);
    expect(commands).toMatchSnapshot();
  });

});
