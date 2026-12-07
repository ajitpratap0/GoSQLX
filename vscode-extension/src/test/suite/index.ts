import * as path from 'path';
import { run } from 'node:test';
import { glob } from 'glob';

export async function runExtensionTests(): Promise<void> {
    const testsRoot = path.resolve(__dirname, '..');
    const files = (await glob('**/*.test.js', { cwd: testsRoot }))
        .sort()
        .map(file => path.resolve(testsRoot, file));
    if (files.length === 0) {
        throw new Error('No compiled extension tests found.');
    }

    // Keep tests inside the VS Code extension host so they can import vscode.
    // Current VS Code ships a Node version with in-process test isolation.
    const options: NonNullable<Parameters<typeof run>[0]> & { isolation: 'none' } = {
        files,
        isolation: 'none',
        timeout: 60000
    };
    let completed = false;
    let failures = 0;
    for await (const event of run(options)) {
        if (event.type === 'test:fail') {
            failures++;
            console.error(event.data.name, event.data.details.error);
        } else if (event.type === 'test:summary') {
            completed = true;
            console.log(event.data.counts);
        }
    }
    if (!completed || failures > 0) {
        throw new Error(`Extension tests failed or did not finish (${failures} reported failures).`);
    }
}

// VS Code invokes the module's exported run() entry point.
export { runExtensionTests as run };
