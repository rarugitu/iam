// Vite build for the embedded UI (PRD §7). Output goes to web/dist, which
// web/embed.go embeds into the binary.
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    // Vite empties dist on every build; public/.gitkeep is copied back so
    // the committed dist/.gitkeep (which lets `go build` embed dist on a
    // fresh clone) survives.
    emptyOutDir: true,
    // The CSP is self-only (PRD §6): never inline assets as data: URIs.
    assetsInlineLimit: 0,
    sourcemap: false,
  },
});
