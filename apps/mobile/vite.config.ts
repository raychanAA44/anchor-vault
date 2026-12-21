import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";

export default defineConfig({
  root: path.resolve(__dirname),
  plugins: [tailwindcss(), svelte()],
  resolve: {
    alias: {
      "@shared": path.resolve(__dirname, "../../src/lib"),
      "@mobile": path.resolve(__dirname, "src/mobile"),
      "@anchor/shared-tokens": path.resolve(__dirname, "../../src/lib/shared-ux/shared-tokens"),
      "@anchor/shared-ui": path.resolve(__dirname, "../../src/lib/shared-ux/shared-ui"),
    },
  },
  build: {
    outDir: path.resolve(__dirname, "dist"),
    emptyOutDir: true,
  },
  server: {
    port: 4175,
    strictPort: true,
    fs: {
      allow: [path.resolve(__dirname, "../..")],
    },
  },
});
