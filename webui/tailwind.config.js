/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        canvas: '#070B14',
        surface: '#0E1525',
        elevated: '#152036',
        border: '#1F2D47',
        accent: '#38BDF8',
        mint: '#10B981',
        amber: '#F59E0B',
        rose: '#F43F5E',
      },
      boxShadow: {
        card: '0 8px 28px -8px rgba(0, 0, 0, 0.55), inset 0 1px 0 0 rgba(255, 255, 255, 0.04)',
        glowSky: '0 8px 24px -4px rgba(56, 189, 248, 0.35)',
        glowMint: '0 8px 24px -4px rgba(16, 185, 129, 0.35)',
      },
    },
  },
  plugins: [],
};
