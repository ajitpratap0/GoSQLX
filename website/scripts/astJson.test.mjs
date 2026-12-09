import { test } from 'node:test';
import assert from 'node:assert/strict';
import { astParseArgs, asAstDocument, astNodeType, astVisibleKeys } from '../src/components/playground/astJson.ts';

test('parse requests opt into v1 while reserving the dialect argument', () => {
  assert.deepEqual(astParseArgs('SELECT 1'), ['SELECT 1', '', 1]);
  assert.deepEqual(astParseArgs('SELECT 1', 'postgresql'), ['SELECT 1', 'postgresql', 1]);
});

test('v1 accepts an empty AST without inventing omitted fields', () => {
  const document = { version: 1, node_type: 'AST' };
  assert.equal(asAstDocument(document), document);
  assert.deepEqual(astVisibleKeys(document, false), ['version', 'node_type']);
  assert.equal('Statements' in document, false);
});

test('parse results reject legacy, malformed, and unsupported documents', () => {
  for (const value of [null, [], 'text', {}, { Statements: [] }, { version: 2, node_type: 'AST' }, { version: 1, node_type: 'SelectStatement' }]) {
    assert.throws(() => asAstDocument(value), /AST JSON v1/);
  }
});

test('node_type preserves AST labels independently of literal Type or legacy type', () => {
  assert.equal(astNodeType({ node_type: 'LiteralValue', Type: 'BOOLEAN', type: 'BOOLEAN' }), 'LiteralValue');
  assert.equal(astNodeType({ node_type: 'SelectStatement' }), 'SelectStatement');
  assert.equal(astNodeType({ type: 'Select' }), 'Select');
  assert.equal(astNodeType({ Line: 1 }), null);
});

test('v1 keeps every emitted field including zero literals and empty pointer objects', () => {
  const literal = { node_type: 'LiteralValue', Value: '', Type: 'STRING' };
  assert.deepEqual(astVisibleKeys(literal, false, true), ['node_type', 'Value', 'Type']);
  const object = { falseLiteral: false, zeroLiteral: 0, emptyPointer: {}, positions: [null] };
  assert.deepEqual(astVisibleKeys(object, false, true), Object.keys(object));
  assert.deepEqual(astVisibleKeys({ empty: '', missing: null, list: [], value: false }, false), ['value']);
});
