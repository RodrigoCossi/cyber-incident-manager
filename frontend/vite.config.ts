import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/ingest": "http://localhost:7071",
      "/incidents": {
        target: "http://localhost:7071",
        // Serve index.html for browser navigation requests so React Router handles the route
        bypass: (req) => {
          if (req.headers.accept?.includes("text/html")) return "/index.html";
        },
      },
      "/orchestrate": "http://localhost:7071",
    },
  },
});
