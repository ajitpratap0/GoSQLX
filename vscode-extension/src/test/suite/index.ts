import { extensionTests } from '../extension.test';

const TEST_TIMEOUT_MS = 20_000;

async function runWithTimeout(name: string, test: () => void | Promise<void>): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
        await Promise.race([
            Promise.resolve().then(test),
            new Promise<never>((_, reject) => {
                timer = setTimeout(() => reject(new Error(`${name} timed out`)), TEST_TIMEOUT_MS);
            })
        ]);
    } finally {
        clearTimeout(timer);
    }
}

// VS Code waits for this promise in its existing extension-host process.
export async function run(): Promise<void> {
    if (extensionTests.length === 0) {
        throw new Error('No VS Code integration tests registered');
    }
    let passed = 0;
    for (const [name, test] of extensionTests) {
        console.log(`VS Code integration: ${name}`);
        // Stop on the first failure; editor state is shared across cases.
        await runWithTimeout(name, test);
        passed++;
    }
    console.log(`VS Code integration: ${passed}/${extensionTests.length} passed`);
}
