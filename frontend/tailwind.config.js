/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        // Bento palette: charcoal tiles on a near-black frame, one slate blue, one warm sand.
        ink: { 950: "#0c0d11", 900: "#101116", 850: "#17181c", 800: "#1d1d20", 700: "#2c2c31", 600: "#3b3b42" },
        accent: { DEFAULT: "#9fb0d4", dim: "#4f6289" },
        sand: "#adada3",
        cream: "#f2efe6",
        sev: { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#38bdf8" },
      },
      fontFamily: {
        sans: ['"Space Mono"', '"Share Tech Mono"', '"Cascadia Mono"', "Consolas", "ui-monospace", "monospace"],
        mono: ['"Space Mono"', '"Share Tech Mono"', '"Cascadia Mono"', "Consolas", "ui-monospace", "monospace"],
      },
    },
  },
  plugins: [],
};
