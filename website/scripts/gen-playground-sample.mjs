// Writes the answers to the playground's first query, computed by the WebAssembly
// build the page ships, so the page shows real results before it has loaded.
//
// Usage: node scripts/gen-playground-sample.mjs   (after scripts/build-wasm.sh)
import { readFileSync, writeFileSync } from 'node:fs';
import vm from 'node:vm';
import { answerBoard, answerQuery } from '../src/components/playground/answers.ts';
import { EXAMPLES } from '../src/components/playground/examples.ts';

const wasm = new URL('../public/wasm/', import.meta.url);
vm.runInThisContext(readFileSync(new URL('wasm_exec.js', wasm), 'utf8'));
const go = new globalThis.Go();
const { instance } = await WebAssembly.instantiate(readFileSync(new URL('gosqlx.wasm', wasm)), go.importObject);
void go.run(instance);

const { gosqlxParse, gosqlxFormat, gosqlxTranspile, gosqlxLint, gosqlxAnalyze, gosqlxValidate } = globalThis;
const call = async (fn, ...args) => JSON.parse(fn(...args));
const orThrow = async (fn, ...args) => {
  const result = await call(fn, ...args);
  if (result.error) throw new Error(result.error);
  return result;
};
const api = {
  parseTimed: async (sql, dialect) => ({ result: await orThrow(gosqlxParse, sql, dialect, 1), us: null }),
  format: (sql, dialect) => orThrow(gosqlxFormat, sql, dialect),
  transpile: (sql, from, to) => orThrow(gosqlxTranspile, sql, from, to),
  lint: (sql, dialect) => call(gosqlxLint, sql, dialect),
  analyze: (sql, dialect) => call(gosqlxAnalyze, sql, dialect),
  validate: (sql, dialect) => call(gosqlxValidate, sql, dialect),
};

const { sql, dialect } = EXAMPLES[0];
const answers = await answerQuery(api, sql, dialect);
if (!answers || answers.problem) throw new Error(`the first example does not parse: ${answers?.problem?.message}`);
const board = await answerBoard(api, sql, dialect);
writeFileSync(new URL('../src/generated/playground-sample.json', import.meta.url), `${JSON.stringify({ ...answers, board }, null, 2)}\n`);
console.log('gen-playground-sample: wrote src/generated/playground-sample.json');
process.exit(0);
