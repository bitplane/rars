// Turns one of the handwritten ESM sources in npm-src/ into its CommonJS twin
// for the Node build, without a bundler. Only the forms those sources use are
// rewritten; anything else stops the build rather than shipping a half-converted
// module.
//
// Usage: node scripts/npm-cjs.mjs < module.js > module.cjs
import { fileURLToPath } from "node:url";

export function toCommonJs(source) {
  const exported = [];
  const local = (from) => (from.startsWith("./") ? from.replace(/\.js$/, ".cjs") : from);
  const converted = source
    .replace(/^import \{([^}]*)\} from "([^"]+)";$/gm,
      (_, names, from) => `const {${names}} = require("${local(from)}");`)
    .replace(/^import (\w+) from "([^"]+)";$/gm,
      (_, name, from) => `const ${name} = require("${local(from)}");`)
    .replace(/\bimport\.meta\.url\b/g, 'require("node:url").pathToFileURL(__filename)')
    .replace(/^export function (\w+)/gm, (_, name) => {
      exported.push(name);
      return `function ${name}`;
    })
    .replace(/^export const \{([^}]*)\}/gm, (_, names) => {
      exported.push(...names.split(",").map((name) => name.trim()).filter(Boolean));
      return `const {${names}}`;
    });
  const left = converted.match(/^(?:import|export)\b.*$|\bimport\.meta\b|\bimport\(/m);
  if (left) throw new Error(`no CommonJS form for: ${left[0]}`);
  if (exported.length === 0) throw new Error("the module exports nothing");
  return `${converted.trimEnd()}\nmodule.exports = { ${exported.join(", ")} };\n`;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  process.stdout.write(toCommonJs(Buffer.concat(chunks).toString("utf8")));
}
