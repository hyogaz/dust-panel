import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}", "./lib/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        abyss: "#020817",
        navy: {
          950: "#030b1a",
          900: "#07182f",
          850: "#0a213f",
          800: "#0d2b52",
          700: "#123a6b",
        },
        ice: {
          50: "#f0f9ff",
          100: "#e0f2fe",
          200: "#bae6fd",
          300: "#7dd3fc",
          400: "#38bdf8",
          500: "#0ea5e9",
          600: "#0284c7",
        },
        silver: "#cbd5e1",
      },
      boxShadow: {
        frost: "0 0 0 1px rgba(125,211,252,.16), 0 24px 70px rgba(0,0,0,.42), inset 0 1px 0 rgba(224,242,254,.08)",
        glow: "0 0 32px rgba(56,189,248,.24)",
      },
      fontFamily: {
        sans: ["Inter", "ui-sans-system", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
    },
  },
  plugins: [],
};

export default config;
