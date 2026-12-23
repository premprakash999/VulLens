import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import fs from 'fs';
import path from 'path';
import {defineConfig} from 'vite';

export default defineConfig(() => {
  const hasCompiledWasm = fs.existsSync(
    path.resolve(import.meta.dirname, 'public/wasm/vulnlens_wasm.js')
  );
  return {
    define: {
      __VULNLENS_WASM_AVAILABLE__: JSON.stringify(hasCompiledWasm),
    },
    plugins: [
      react(),
      tailwindcss(),
      // React Fast Refresh injects an inline preamble in dev mode only; production builds stay strict.
      {
        name: 'dev-only-csp-hmr',
        apply: 'serve',
        transformIndexHtml(html: string): string {
          return html
            .replace(
              "script-src 'self' 'wasm-unsafe-eval'",
              "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'"
            )
            .replace("style-src-elem 'self'", "style-src-elem 'self' 'unsafe-inline'");
        },
      },
      // Copies src/assets into dist/ so root-relative URLs like
      // "/src/assets/images/..." (e.g. generate_image output) still resolve
      // in production builds. Do not remove.
      {
        name: 'copy-unbundled-src-assets',
        apply: 'build',
        closeBundle(error?: Error): void {
          if (error) {
            return;
          }
          const distDir = path.resolve(import.meta.dirname, 'dist');
          const srcAssets = path.resolve(import.meta.dirname, 'src/assets');
          const distAssets = path.resolve(distDir, 'src/assets');
          if (fs.existsSync(distDir) && fs.existsSync(srcAssets)) {
            fs.cpSync(srcAssets, distAssets, {recursive: true, force: true});
          }
        },
      },
    ],
    resolve: {
      alias: {
        '@': path.resolve(import.meta.dirname, '.'),
      },
    },
    worker: {
      format: 'es' as const,
    },
    build: {
      target: 'es2022',
      sourcemap: false,
      chunkSizeWarningLimit: 600,
      rollupOptions: {
        output: {
          // Stable vendor/data chunks improve long-term caching and keep the entry chunk small.
          manualChunks(id: string) {
            // Vite's dynamic-import preload helper is needed by the entry chunk. Left unassigned,
            // the bundler hoisted it into `vendor-pdf`, which forced the ~790 kB PDF library to be
            // modulepreloaded on every page load. Keeping it in its own tiny chunk lets jsPDF stay
            // truly lazy (loaded only when a report is exported).
            if (id.includes('preload-helper')) return 'preload-helper';
            if (id.includes('node_modules')) {
              if (/[\\/](react|react-dom|scheduler)[\\/]/.test(id)) return 'vendor-react';
              if (id.includes('jspdf') || id.includes('html2canvas') || id.includes('canvg')) return 'vendor-pdf';
              if (id.includes('radix') || id.includes('lucide')) return 'vendor-ui';
            }
            if (id.includes('/src/data/bundled-advisories') || id.includes('/src/rules/')) return 'data-security';
            return undefined;
          },
        },
      },
    },
    server: {
      // HMR can be disabled via the DISABLE_HMR environment variable.
      hmr: process.env.DISABLE_HMR !== 'true',
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
  };
});
