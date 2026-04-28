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
        // Serve index.html for React Router navigation (not for API/binary responses)
        bypass: (req) => {
          if (req.url?.endsWith("/report")) return null; // let PDF download through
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
