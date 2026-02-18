import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'
import { fileURLToPath } from 'url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      // libsodium-wrappers-sumo ESM build requires the peer libsodium-sumo.mjs
      // in the same directory — it isn't there. Alias both to their self-contained
      // CJS/UMD bundles so Vite's esbuild can pre-bundle them correctly.
      'libsodium-wrappers-sumo': path.resolve(
        __dirname,
        'node_modules/libsodium-wrappers-sumo/dist/modules-sumo/libsodium-wrappers.js',
      ),
      'libsodium-sumo': path.resolve(
        __dirname,
        'node_modules/libsodium-sumo/dist/modules-sumo/libsodium-sumo.js',
      ),
    },
  },
})
