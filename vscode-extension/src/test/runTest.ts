import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { runTests } from '@vscode/test-electron';

async function main() {
    // Keep the user-data dir short: VS Code puts a unix socket inside it and the
    // OS limits socket paths to about 103 characters, which deep checkouts exceed
    // (listen EINVAL on macOS).
    const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gosqlx-vscode-'));
    try {
        // The folder containing the Extension Manifest package.json
        const extensionDevelopmentPath = path.resolve(__dirname, '../../');

        // The path to the test runner script
        const extensionTestsPath = path.resolve(__dirname, './suite/index');

        // Download VS Code, unzip it, and run the integration tests
        await runTests({
            extensionDevelopmentPath,
            extensionTestsPath,
            launchArgs: ['--user-data-dir', userDataDir, '--disable-extensions']
        });
    } catch (err) {
        console.error('Failed to run tests:', err);
        process.exitCode = 1;
    } finally {
        fs.rmSync(userDataDir, { recursive: true, force: true });
    }
}

main();
