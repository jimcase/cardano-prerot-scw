import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { nodePolyfills } from "vite-plugin-node-polyfills";
import wasm from "vite-plugin-wasm";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const lodashEsDir = path.resolve(__dirname, "node_modules/lodash-es");

const DEFAULT_CONNECT_ORIGINS = [
  "https://cardano-preprod.blockfrost.io",
  "https://preprod.koios.rest",
  "https://preprod.gomaestro-api.org",
];

function parseExtraConnectOrigins(raw: string | undefined): string[] {
  if (!raw) return [];
  const out = new Set<string>();
  for (const token of raw.split(/[,\s]+/)) {
    const trimmed = token.trim();
    if (!trimmed || /[\s;,'"]/.test(trimmed)) continue;
    try {
      const u = new URL(trimmed);
      const isLocalHttp =
        u.protocol === "http:" &&
        (u.hostname === "localhost" || u.hostname === "127.0.0.1");
      if (u.protocol === "https:" || isLocalHttp) {
        out.add(u.origin);
      }
    } catch {
      // Ignore malformed entry
    }
  }
  return [...out].sort();
}

function buildMetaCsp(extraOrigins: string[]): string {
  const connectSrc = ["'self'", ...DEFAULT_CONNECT_ORIGINS, ...extraOrigins];
  return [
    "default-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "object-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self'",
    "img-src 'self' data: blob:",
    "font-src 'self'",
    `connect-src ${connectSrc.join(" ")}`,
  ].join("; ");
}

function computeDigests(buf: Buffer): {
  bytes: number;
  sha256: string;
  sri: string;
} {
  return {
    bytes: buf.byteLength,
    sha256: crypto.createHash("sha256").update(buf).digest("hex"),
    sri: `sha384-${crypto.createHash("sha384").update(buf).digest("base64")}`,
  };
}

function walkFilesSorted(dir: string, rootDir = dir): string[] {
  const entries = fs
    .readdirSync(dir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name));
  const out: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFilesSorted(full, rootDir));
    } else if (entry.isFile()) {
      out.push(path.relative(rootDir, full).split(path.sep).join("/"));
    }
  }
  return out;
}

function sriAndCspPlugin(): Plugin {
  let distDir = path.resolve(__dirname, "dist");
  return {
    name: "pq-vault-sri-csp-manifest",
    apply: "build",
    configResolved(resolved) {
      distDir = path.resolve(resolved.root, resolved.build.outDir);
    },
    closeBundle() {
      const indexPath = path.join(distDir, "index.html");
      if (!fs.existsSync(indexPath)) return;

      let html = fs.readFileSync(indexPath, "utf8");

      const applyIntegrityAttr = (tag: string, relAssetPath: string): string => {
        const cleanRel = relAssetPath.replace(/^\/+/, "");
        const assetPath = path.join(distDir, cleanRel);
        if (!fs.existsSync(assetPath)) return tag;
        const { sri } = computeDigests(fs.readFileSync(assetPath));

        let next = tag
          .replace(/\s+integrity="[^"]*"/gi, "")
          .replace(/\s+crossorigin(?:="[^"]*")?/gi, "");
        next = next.replace(
          />$/,
          ` integrity="${sri}" crossorigin="anonymous">`
        );
        return next;
      };

      html = html.replace(
        /<script\b[^>]*\bsrc="(\/assets\/[^"]+)"[^>]*>/gi,
        (tag, src: string) => applyIntegrityAttr(tag, src)
      );
      html = html.replace(
        /<link\b[^>]*\bhref="(\/assets\/[^"]+)"[^>]*>/gi,
        (tag, href: string) => applyIntegrityAttr(tag, href)
      );

      const extraOrigins = parseExtraConnectOrigins(
        process.env.VITE_CSP_EXTRA_CONNECT_SRC
      );
      const cspContent = buildMetaCsp(extraOrigins);
      const metaTags =
        `    <meta http-equiv="Content-Security-Policy" content="${cspContent}" />\n` +
        `    <meta name="referrer" content="no-referrer" />\n`;

      if (!html.includes('http-equiv="Content-Security-Policy"')) {
        html = html.replace("<title>", `${metaTags}    <title>`);
      }

      fs.writeFileSync(indexPath, html, "utf8");

      const manifestPath = path.join(distDir, "build-manifest.json");
      if (fs.existsSync(manifestPath)) {
        fs.unlinkSync(manifestPath);
      }
      const files: Record<
        string,
        { bytes: number; sha256: string; sri: string }
      > = {};
      for (const rel of walkFilesSorted(distDir)) {
        files[rel] = computeDigests(fs.readFileSync(path.join(distDir, rel)));
      }
      fs.writeFileSync(
        manifestPath,
        JSON.stringify({ schemaVersion: 1, files }, null, 2) + "\n",
        "utf8"
      );
    },
  };
}

const DEV_SECURITY_HEADERS = {
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Permissions-Policy":
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
};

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
    sriAndCspPlugin(),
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
  server: {
    headers: DEV_SECURITY_HEADERS,
    proxy: {
      "/api": {
        target: process.env.VITE_BACKEND_PROXY_TARGET || "http://127.0.0.1:8787",
        changeOrigin: true,
      },
    },
  },
  preview: {
    headers: DEV_SECURITY_HEADERS,
  },
  build: {
    target: "esnext",
    sourcemap: false,
    minify: "esbuild",
  },
});
