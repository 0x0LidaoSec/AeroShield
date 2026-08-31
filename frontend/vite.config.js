import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    host: '0.0.0.0',   // Accessible from outside the container
    port: 5173,
    strictPort: true,
    watch: {
      usePolling: true, // Required for file watching inside Docker
    },
  },
});
