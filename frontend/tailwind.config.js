/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        // Hack The Box inspired palette
        htb: {
          green: "#9FEF00",        // primary neon accent
          "green-dim": "#7BBF00",  // hover / pressed
          "green-deep": "#3D5C00", // borders / rings
          bg: "#111927",           // app background
          surface: "#1A2332",      // cards / panels
          "surface-2": "#141D2B",  // nav / footer
          border: "#2A3A4F",       // dividers
          muted: "#7B8B9A",        // secondary text
          danger: "#FF3E3E",
          warn: "#FFAF00",
        },
      },
      fontFamily: {
        mono: ['"JetBrains Mono"', '"Fira Code"', "ui-monospace", "monospace"],
        sans: ['"Inter"', "ui-sans-serif", "system-ui", "sans-serif"],
      },
      boxShadow: {
        "htb-glow": "0 0 8px rgba(159, 239, 0, 0.35)",
        "htb-glow-strong": "0 0 16px rgba(159, 239, 0, 0.55)",
      },
    },
  },
  plugins: [],
};
