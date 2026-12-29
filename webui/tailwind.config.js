/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        canvas: '#090D16',
        surface: '#111827',
        elevated: '#172033',
        border: '#23304A',
        accent: '#38BDF8',
        mint: '#10B981',
        amber: '#F59E0B',
        rose: '#F43F5E',
      },
    },
  },
  plugins: [],
};
