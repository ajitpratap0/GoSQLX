import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { validateConfiguration } from '../../utils/validation';
import { initializationOptions } from '../../utils/initializationOptions';

test('automatic server restarts re-read the current lint profile', () => {
    let profile = 'core';
    const initialize = initializationOptions(() => ({
        get<T>(name: string, fallback?: T) {
            return name === 'lintProfile' ? profile as T : fallback;
        }
    }));
    assert.equal(initialize().lintProfile, 'core');
    profile = 'full';
    assert.equal(initialize().lintProfile, 'full');
    profile = 'off';
    assert.deepEqual(initialize(), {
        dialect: 'generic', lintProfile: 'off',
        format: { indentSize: null, uppercaseKeywords: true },
        validation: { enable: true }
    });
});

test('format settings reach the server, and an unset indent is valid', () => {
    const values: Record<string, unknown> = { 'format.indentSize': 4, 'format.uppercaseKeywords': false };
    const initialize = initializationOptions(() => ({
        get<T>(name: string, fallback?: T) {
            return (name in values ? values[name] : fallback) as T;
        }
    }));
    assert.deepEqual(initialize().format, { indentSize: 4, uppercaseKeywords: false });

    const manifest = JSON.parse(readFileSync(join(__dirname, '../../../package.json'), 'utf8'));
    const properties = manifest.contributes.configuration.properties;
    const indentSize = properties['gosqlx.format.indentSize'].default;
    const uppercaseKeywords = properties['gosqlx.format.uppercaseKeywords'].default;
    assert.deepEqual({ indentSize, uppercaseKeywords }, { indentSize: null, uppercaseKeywords: true });
    assert.deepEqual(validateConfiguration({ format: { indentSize, uppercaseKeywords } }), []);
});

test('lintProfile defaults to syntax only and accepts the advertised profiles', () => {
    const manifest = JSON.parse(readFileSync(join(__dirname, '../../../package.json'), 'utf8'));
    const profile = manifest.contributes.configuration.properties['gosqlx.lintProfile'];
    assert.equal(profile.default, 'off');
    assert.deepEqual(profile.enum, ['off', 'core', 'full']);
    for (const lintProfile of profile.enum) {
        assert.deepEqual(validateConfiguration({ lintProfile }), []);
    }
    for (const lintProfile of ['unknown', false, null]) {
        assert.ok(validateConfiguration({ lintProfile }).some(r => !r.valid));
    }
});
