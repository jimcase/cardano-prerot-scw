import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { PlutusBlueprint } from "./types.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export function defaultBlueprintPath(): string {
  return path.resolve(__dirname, "../../onchain/plutus.json");
}

export function loadBlueprint(blueprintPath = defaultBlueprintPath()): PlutusBlueprint {
  const raw = fs.readFileSync(blueprintPath, "utf8");
  return JSON.parse(raw) as PlutusBlueprint;
}

export { BUNDLED_BLUEPRINT } from "./bundled-blueprint.js";
export {
  deriveThreadNftScript,
  deriveWalletScripts,
  derivePqWalletScripts,
  deriveMultisigPqWalletScripts,
  getRefLockScript,
  type PqWalletScriptConfig,
} from "./blueprint-core.js";
