import { defineConfig } from "vite";
import { resolve } from "node:path";

export default defineConfig({
  clearScreen: false,
  server: { port: 1420, strictPort: true, watch: { ignored: ["**/src-tauri/**"] } },
  build: {
    target: ["es2021", "safari15"],
    rollupOptions: {
      input: { hole: resolve(__dirname, "hole.html"), setup: resolve(__dirname, "setup.html") },
    },
  },
});
