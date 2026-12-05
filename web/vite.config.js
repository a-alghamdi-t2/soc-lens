import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// npm run dev: the React pages on http://localhost:5173, API calls passed to python -m soc_web on port 8000.
export default defineConfig({
  plugins: [react()],
  server: { proxy: { '/api': 'http://127.0.0.1:8000' } },
  // Relative file names: the server adds the base path (e.g. /soclens) when it serves the page.
  base: './',
  build: { outDir: 'dist', emptyOutDir: true, sourcemap: false },
});
