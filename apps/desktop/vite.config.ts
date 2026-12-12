import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// Tauri loads the dev server on a fixed port and the built `dist/` in production.
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 31420,
    strictPort: true,
    host: "127.0.0.1",
  },
  build: {
    target: "es2022",
    outDir: "dist",
    emptyOutDir: true,
  },
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
  },
});
