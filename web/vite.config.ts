import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { nodePolyfills } from "vite-plugin-node-polyfills";
import wasm from "vite-plugin-wasm";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const lodashEsDir = path.resolve(__dirname, "node_modules/lodash-es");

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    wasm(),
    nodePolyfills({
      include: ["buffer", "process", "stream", "util", "events", "crypto"],
      globals: {
        Buffer: true,
        global: true,
        process: true,
      },
    }),
  ],
  resolve: {
    alias: [
      { find: /^lodash\/(.*)$/, replacement: `${lodashEsDir}/$1` },
      { find: /^lodash$/, replacement: `${lodashEsDir}/lodash.js` },
    ],
  },
  optimizeDeps: {
    include: [
      "@cardano-prerot/scw-offchain/browser",
      "@meshsdk/core",
      "@meshsdk/core-cst",
      "bip39",
    ],
    esbuildOptions: {
      target: "esnext",
    },
  },
  build: {
    target: "esnext",
  },
});
