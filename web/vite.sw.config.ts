// The service worker (NAV §5.10), built on its own after the app: one
// self-contained classic script at the fixed name dist/sw.js, which the
// UI registers with scope "/". It must not be hashed or put under assets/,
// whose year-long cache would keep browsers from seeing a new release.
import { defineConfig } from "vite";

export default defineConfig({
  publicDir: false,
  build: {
    outDir: "dist",
    emptyOutDir: false,
    sourcemap: false,
    lib: {
      entry: "src/sw.ts",
      formats: ["iife"],
      name: "iamServiceWorker",
      fileName: () => "sw.js",
    },
  },
});
