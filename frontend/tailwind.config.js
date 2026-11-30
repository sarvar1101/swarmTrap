/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        void: '#0D1015',
        surface: '#141921',
        elevated: '#1B222D',
        hairline: '#26303E',
        ink: {
          DEFAULT: '#E6EDF3',
          secondary: '#A3B1C2',
          muted: '#728094',
        },
        amber: {
          signal: '#E8A838',
        },
        mint: {
          signal: '#38C69D',
        },
        coral: {
          signal: '#EF5B5B',
        },
        iris: {
          signal: '#9F7AEA',
        },
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
    },
  },
  plugins: [],
}
