const { spawnSync } = require('node:child_process');
const path = require('node:path');
const { globSync } = require('glob');

const root = path.resolve(__dirname, '..');
const files = globSync('out/test/unit/**/*.test.js', { cwd: root, absolute: true }).sort();
if (files.length === 0) {
    console.error('No compiled unit tests found. Run npm run compile first.');
    process.exit(1);
}

// Pass concrete paths: Node 20 does not expand CLI globs, and npm also runs on Windows.
const result = spawnSync(process.execPath, ['--test', ...files], { cwd: root, stdio: 'inherit' });
if (result.error) {
    console.error(result.error);
}
process.exitCode = result.status ?? 1;
