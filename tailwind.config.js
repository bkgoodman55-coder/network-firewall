/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        navy: {
          950: 'rgb(var(--nf-bg-rgb) / <alpha-value>)',
          900: 'rgb(var(--nf-surface-rgb) / <alpha-value>)',
          850: 'rgb(var(--nf-surface-2-rgb) / <alpha-value>)',
          800: 'rgb(var(--nf-surface-2-rgb) / <alpha-value>)',
          700: 'rgb(var(--nf-border-rgb) / <alpha-value>)',
          600: 'rgb(var(--nf-border-rgb) / <alpha-value>)',
        },
        shield: {
          emerald: '#10B981',
          accent: '#3B82F6',
          indigo: '#6366F1',
          amber: '#F59E0B',
          danger: '#EF4444',
        },
      },
      fontFamily: {
        sans: ['Inter', 'Segoe UI', '-apple-system', 'BlinkMacSystemFont', 'sans-serif'],
        mono: ['JetBrains Mono', 'Cascadia Code', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};
