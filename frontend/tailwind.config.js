/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        // Near-black surfaces with a faint blue cast. Borders are quiet.
        ink: { 950: "#07090d", 900: "#0b0d12", 850: "#0d1016", 800: "#0f1218", 700: "#1c2029", 600: "#2a2f3a" },
        // Monochrome accent. Color is reserved for severity and status.
        accent: { DEFAULT: "#f3f4f6", dim: "#3a404c" },
        sev: { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#38bdf8" },
      },
      fontFamily: {
        sans: ["Inter", "ui-sans-serif", "system-ui", "-apple-system", "Segoe UI", "sans-serif"],
        mono: ["ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
