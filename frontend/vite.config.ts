import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/ingest": {
        target: "http://localhost:7071",
        rewrite: (path) => `/api${path}`,
      },
      "/incidents": {
        target: "http://localhost:7071",
        rewrite: (path) => `/api${path}`,
        // Serve index.html for browser navigation (React Router); let fetch() calls through to backend
        bypass: (req) => {
          if (req.headers.accept?.includes("text/html")) return "/index.html";
        },
      },
      "/orchestrate": {
        target: "http://localhost:7071",
        rewrite: (path) => `/api${path}`,
      },
    },
  },
});
