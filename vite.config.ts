import { defineConfig } from "vitest/config";

export default defineConfig({
  // No modulepreload polyfill: it is the only fetch() in the bundle, and the CSP blocks fetch anyway.
  build: { target: "es2022", sourcemap: false, modulePreload: { polyfill: false } },
  worker: { format: "es" },
  test: { include: ["tests/**/*.test.ts"], testTimeout: 60_000 },
});
