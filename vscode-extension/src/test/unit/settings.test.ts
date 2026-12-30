import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import Module from 'node:module';
import { join } from 'node:path';
import { test } from 'node:test';
import {
    analyzeArgs,
    applyMetricsSetting,
    LIVE_SETTING_KEYS,
    liveSettings
} from '../../utils/initializationOptions';

function settings(values: Record<string, unknown>) {
    return {
        get<T>(name: string, fallback?: T) {
            return (name in values ? values[name] : fallback) as T;
        }
    };
}

const read = (file: string) => readFileSync(join(__dirname, '../../..', file), 'utf8');
const extension = read('src/extension.ts');

test('analyze passes the configured dialect and omits the default', () => {
    assert.deepEqual(analyzeArgs(settings({})), ['analyze']);
    assert.deepEqual(analyzeArgs(settings({ dialect: 'generic' })), ['analyze']);
    assert.deepEqual(analyzeArgs(settings({ dialect: '' })), ['analyze']);
    assert.deepEqual(analyzeArgs(settings({ dialect: 'sqlserver' })), ['analyze', '--dialect', 'sqlserver']);
    assert.ok(extension.includes('spawn(executablePath, analyzeArgs(config)'));
});

test('validation.enable is sent to the server, live and at startup', () => {
    assert.deepEqual(liveSettings(settings({})).validation, { enable: true });
    assert.deepEqual(liveSettings(settings({ 'validation.enable': false })).validation, { enable: false });
    assert.ok(LIVE_SETTING_KEYS.includes('gosqlx.validation'));
    assert.ok(extension.includes('LIVE_SETTING_KEYS.some('));
    assert.ok(extension.includes('settings: { gosqlx: liveSettings(newConfig) }'));
    const manifest = JSON.parse(read('package.json'));
    assert.equal(manifest.contributes.configuration.properties['gosqlx.validation.enable'].scope, 'window');
});

test('collectMetrics turns the collector off, discarding timings, and on again', async () => {
    // metrics.ts needs the vscode module only for its UI helpers.
    const loader = Module as unknown as { _load(request: string, ...rest: unknown[]): unknown };
    const load = loader._load;
    loader._load = (request, ...rest) => request === 'vscode' ? {} : load(request, ...rest);
    let metrics: typeof import('../../utils/metrics');
    try {
        metrics = await import('../../utils/metrics');
    } finally {
        loader._load = load;
    }

    const collector = metrics.MetricsCollector.getInstance();
    collector.record('command.format', 1);
    applyMetricsSetting(settings({ 'performance.collectMetrics': false }), collector);
    collector.record('command.format', 1);
    assert.equal(collector.getStats('command.format'), undefined);
    assert.match(collector.getSummary(), /Collection is off/);

    applyMetricsSetting(settings({}), collector);
    collector.record('command.format', 1);
    assert.equal(collector.getStats('command.format')?.count, 1);
    collector.dispose();
    assert.equal(extension.split('applyMetricsSetting(').length - 1, 2, 'applied at activation and on change');
});
