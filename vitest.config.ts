import { defineConfig } from "vitest/config";

// Frontend unit tests only: no DOM and no Tauri runtime. The IPC module is
// imported for its real exports; every invoke() stays untested here because it
// needs the Rust side.
export default defineConfig({
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
  },
});
