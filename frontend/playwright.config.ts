import { defineConfig } from "@playwright/test";
export default defineConfig({
  timeout: 180000,
  expect: { timeout: 60000 },
  use: {
    channel: "chrome",
    baseURL: "http://127.0.0.1:14175",
    viewport: { width: 1440, height: 940 },
  },
  webServer: [
    {
      command:
        "cd .. && PYTHONPATH=. .venv/bin/python frontend/tests/server.py",
      url: "http://127.0.0.1:18004/openapi.json",
    },
    {
      command: "npm run preview -- --mode e2e --port 14175 --strictPort",
      url: "http://127.0.0.1:14175",
    },
  ],
});
