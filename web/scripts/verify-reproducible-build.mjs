import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");
const distDir = path.join(webDir, "dist");

function snapshotDist(dir) {
  const map = new Map();
  const walk = (cur) => {
    const entries = fs
      .readdirSync(cur, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        const rel = path.relative(dir, full).split(path.sep).join("/");
        const buf = fs.readFileSync(full);
        map.set(rel, {
          bytes: buf.byteLength,
          sha256: crypto.createHash("sha256").update(buf).digest("hex"),
          sri: `sha384-${crypto.createHash("sha384").update(buf).digest("base64")}`,
        });
      }
    }
  };
  walk(dir);
  return map;
}

function runViteBuild() {
  fs.rmSync(distDir, { recursive: true, force: true });
  execFileSync("pnpm", ["run", "build"], {
    cwd: webDir,
    stdio: "inherit",
    env: { ...process.env, SOURCE_DATE_EPOCH: "1700000000" },
  });
}

runViteBuild();
const build1 = snapshotDist(distDir);

runViteBuild();
const build2 = snapshotDist(distDir);

if (build1.size !== build2.size) {
  throw new Error(
    `Reproducible build failed: file count changed (${build1.size} vs ${build2.size})`
  );
}

for (const [rel, meta1] of build1.entries()) {
  const meta2 = build2.get(rel);
  if (!meta2 || meta1.sha256 !== meta2.sha256) {
    throw new Error(`Non-deterministic output detected for ${rel}`);
  }
}

const manifestPath = path.join(distDir, "build-manifest.json");
const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
for (const [rel, expected] of Object.entries(manifest.files)) {
  const actual = build2.get(rel);
  if (!actual || actual.sha256 !== expected.sha256 || actual.sri !== expected.sri) {
    throw new Error(`Manifest mismatch for ${rel}`);
  }
}

const indexHtml = fs.readFileSync(path.join(distDir, "index.html"), "utf8");
if (!indexHtml.includes('http-equiv="Content-Security-Policy"')) {
  throw new Error("dist/index.html is missing strict Content-Security-Policy meta");
}

const assetRefs = [
  ...indexHtml.matchAll(
    /<(?:script|link)\b[^>]*(?:src|href)="(\/assets\/[^"]+)"[^>]*>/gi
  ),
];
if (assetRefs.length === 0) {
  throw new Error("No /assets/ script or link tags found in dist/index.html");
}
for (const match of assetRefs) {
  const tag = match[0];
  const rel = match[1].replace(/^\/+/, "");
  const integrityMatch = tag.match(/\bintegrity="(sha384-[^"]+)"/i);
  if (!integrityMatch) {
    throw new Error(`Missing SRI integrity attribute on tag for ${rel}`);
  }
  const actual = build2.get(rel);
  if (!actual || integrityMatch[1] !== actual.sri) {
    throw new Error(`SRI hash mismatch on tag for ${rel}`);
  }
}

console.log(
  `Verified reproducible build (${build2.size} deterministic files + ${assetRefs.length} SRI tags + strict CSP).`
);
