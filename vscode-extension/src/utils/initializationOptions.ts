import type { WorkspaceConfiguration } from 'vscode';

type ServerSettings = Pick<WorkspaceConfiguration, 'get'>;

// The language client reuses its options on automatic server restarts.
// Read a fresh snapshot for each initialize request, including after a live change.
export function initializationOptions(readSettings: () => ServerSettings) {
    return () => {
        const config = readSettings();
        return {
            dialect: config.get<string>('dialect', 'generic'),
            lintProfile: config.get<string>('lintProfile', 'off'),
            format: {
                indentSize: config.get<number>('format.indentSize', 2),
                uppercaseKeywords: config.get<boolean>('format.uppercaseKeywords', true)
            }
        };
    };
}
