import type { WorkspaceConfiguration } from 'vscode';

type ServerSettings = Pick<WorkspaceConfiguration, 'get'>;

// null leaves the indent to the editor's tab size.
export function formatSettings(config: ServerSettings) {
    return {
        indentSize: config.get<number | null>('format.indentSize', null),
        uppercaseKeywords: config.get<boolean>('format.uppercaseKeywords', true)
    };
}

// The language client reuses its options on automatic server restarts.
// Read a fresh snapshot for each initialize request, including after a live change.
export function initializationOptions(readSettings: () => ServerSettings) {
    return () => {
        const config = readSettings();
        return {
            dialect: config.get<string>('dialect', 'generic'),
            lintProfile: config.get<string>('lintProfile', 'off'),
            format: formatSettings(config)
        };
    };
}
