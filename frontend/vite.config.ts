import { defineConfig } from "vite";
import tailwindcss from "@tailwindcss/vite";
const proxy = (port: number) => ({
  "/api": {
    target: "http://127.0.0.1:" + port,
    changeOrigin: true,
    rewrite: (path: string) => path.replace(/^\/api/, ""),
  },
});
export default defineConfig(({ mode }) => {
  const local = {
    host: "127.0.0.1",
    proxy: proxy(mode === "e2e" ? 18004 : 8000),
  };
  return { plugins: [tailwindcss()], server: local, preview: local };
});
