import { env } from 'node:process';
import { devkitWorkspaceSource } from '@docouno/env/vite';
import react from '@vitejs/plugin-react';
import { createLogger, defineConfig } from 'vite';

// Vite warns and preserves unresolved asset URLs. The Hub has no runtime asset directory.
const logger = createLogger();
const warnOnce = logger.warnOnce;
logger.warnOnce = (message, options) => {
  if (message.includes('to be resolved at runtime')) {
    throw new Error(`Unresolved Web asset: ${message.trim()}`);
  }
  warnOnce(message, options);
};
const logError = logger.error;
logger.error = (message, options) => {
  if (message.includes('http proxy error')) {
    logError('API proxy error: Hub is unavailable', options);
    return;
  }
  logError(message, options);
};

export default defineConfig({
  // Only Vite-processed resources may receive immutable cache headers.
  publicDir: false,
  customLogger: logger,
  plugins: [devkitWorkspaceSource(), react()],
  // The Hub embeds the files linked directly from index.html.
  build: { rolldownOptions: { output: { codeSplitting: false } } },
  cacheDir: 'node_modules/.cache/devkit-vite',
  resolve: { dedupe: ['react', 'react-dom'] },
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: true,
    cors: false,
    ...(env.DEVKIT_API_TARGET
      ? { proxy: { '/api': { target: env.DEVKIT_API_TARGET, changeOrigin: false, ws: false } } }
      : {}),
  },
});
