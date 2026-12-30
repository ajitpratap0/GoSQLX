import type { WorkspaceConfiguration } from 'vscode';

type ServerSettings = Pick<WorkspaceConfiguration, 'get'>;

// null leaves the indent to the editor's tab size.
export function formatSettings(config: ServerSettings) {
    return {
        indentSize: config.get<number | null>('format.indentSize', null),
        uppercaseKeywords: config.get<boolean>('format.uppercaseKeywords', true)
    };
}

// Settings the running server applies without a restart.
export function liveSettings(config: ServerSettings) {
    return {
        lintProfile: config.get<string>('lintProfile', 'off'),
        format: formatSettings(config),
        validation: { enable: config.get<boolean>('validation.enable', true) }
    };
}

export const LIVE_SETTING_KEYS = ['gosqlx.lintProfile', 'gosqlx.format', 'gosqlx.validation'];

// Without --dialect the CLI applies its own default (or .gosqlx.yml).
export function analyzeArgs(config: ServerSettings): string[] {
    const dialect = config.get<string>('dialect', 'generic');
    return dialect && dialect !== 'generic' ? ['analyze', '--dialect', dialect] : ['analyze'];
}

export function applyMetricsSetting(
    config: ServerSettings,
    collector: { enable(): void; disable(): void }
): void {
    if (config.get<boolean>('performance.collectMetrics', true)) {
        collector.enable();
    } else {
        collector.disable();
    }
}

// The language client reuses its options on automatic server restarts.
// Read a fresh snapshot for each initialize request, including after a live change.
export function initializationOptions(readSettings: () => ServerSettings) {
    return () => {
        const config = readSettings();
        return {
            dialect: config.get<string>('dialect', 'generic'),
            ...liveSettings(config)
        };
    };
}
