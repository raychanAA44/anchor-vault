import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import tailwindcss from "@tailwindcss/vite";

// Anchor Vault V0.1 — Tauri devUrl 对齐 1420，严格单端口绑定。
export default defineConfig({
  plugins: [svelte(), tailwindcss()],
  server: {
    port: 1420,
    strictPort: true
  },
  clearScreen: false,
  envPrefix: ["VITE_", "TAURI_ENV_*"]
});
