import * as assert from 'assert';
import * as vscode from 'vscode';

export const extensionTests: ReadonlyArray<readonly [string, () => void | Promise<void>]> = [
    ['Extension should be present', () => {
        const extension = vscode.extensions.getExtension('ajitpratap0.gosqlx');
        assert.ok(extension, 'Extension should be installed');
    }],

    ['Extension should activate on SQL file', async () => {
        // Create a new SQL document
        const document = await vscode.workspace.openTextDocument({
            language: 'sql',
            content: 'SELECT * FROM users;'
        });

        // Show the document to trigger activation
        await vscode.window.showTextDocument(document);

        const extension = vscode.extensions.getExtension('ajitpratap0.gosqlx');
        assert.ok(extension, 'Extension should be installed');
        const activationDeadline = Date.now() + 10_000;
        while (!extension.isActive && Date.now() < activationDeadline) {
            await new Promise(resolve => setTimeout(resolve, 50));
        }
        assert.ok(extension.isActive, 'Opening an SQL document should activate GoSQLX');
    }],

    ['Commands should be registered', async () => {
        const commands = await vscode.commands.getCommands(true);

        const expectedCommands = [
            'gosqlx.validate',
            'gosqlx.format',
            'gosqlx.analyze',
            'gosqlx.restartServer',
            'gosqlx.showOutput'
        ];

        for (const cmd of expectedCommands) {
            assert.ok(
                commands.includes(cmd),
                `Command ${cmd} should be registered`
            );
        }
    }],

    ['Configuration should have defaults', () => {
        const config = vscode.workspace.getConfiguration('gosqlx');

        assert.strictEqual(config.get('enable'), true, 'enable should default to true');
        assert.strictEqual(config.get('executablePath'), '', 'An empty executablePath selects automatic discovery');
        assert.strictEqual(config.get('format.indentSize'), null, 'indentSize should default to the editor tab size');
        assert.strictEqual(config.get('format.uppercaseKeywords'), true, 'uppercaseKeywords should default to true');
        assert.strictEqual(config.get('dialect'), 'generic', 'dialect should default to generic');
    }],

    ['SQL language should be recognized', async () => {
        const document = await vscode.workspace.openTextDocument({
            language: 'sql',
            content: 'SELECT 1;'
        });

        assert.strictEqual(document.languageId, 'sql', 'Document should be recognized as SQL');
    }],

    ['Definition, references and rename should work through the language server', async () => {
        const sql = [
            'CREATE TABLE orders (id INT, total INT);',
            'WITH recent AS (SELECT * FROM orders)',
            'SELECT r.id FROM recent r WHERE r.total > 100;'
        ].join('\n');
        const document = await vscode.workspace.openTextDocument({ language: 'sql', content: sql });
        await vscode.window.showTextDocument(document);

        const at = (line: number, text: string) =>
            new vscode.Position(line, document.lineAt(line).text.indexOf(text));
        const references = async (position: vscode.Position) => {
            const found = await vscode.commands.executeCommand<vscode.Location[]>(
                'vscode.executeReferenceProvider', document.uri, position);
            return found.map(({ range }) => `${range.start.line}:${range.start.character}`);
        };

        // The server starts in the background after activation.
        const table = at(1, 'orders');
        const deadline = Date.now() + 15_000;
        while ((await references(table)).length === 0 && Date.now() < deadline) {
            await new Promise(resolve => setTimeout(resolve, 100));
        }
        assert.deepStrictEqual(await references(table), ['0:13', '1:30'], 'table references');
        assert.deepStrictEqual(await references(at(2, 'recent')), ['1:5', '2:17'], 'CTE references');
        assert.deepStrictEqual(await references(at(2, 'r.id')), ['2:7', '2:24', '2:32'], 'alias references');

        const definitions = await vscode.commands.executeCommand<vscode.Location[]>(
            'vscode.executeDefinitionProvider', document.uri, table);
        assert.deepStrictEqual(definitions.map(({ range }) => document.getText(range)), ['orders']);
        assert.strictEqual(definitions[0].range.start.line, 0);

        const edit = await vscode.commands.executeCommand<vscode.WorkspaceEdit>(
            'vscode.executeDocumentRenameProvider', document.uri, at(2, 'recent'), 'latest');
        assert.ok(await vscode.workspace.applyEdit(edit), 'rename should apply');
        assert.strictEqual(document.getText(), sql.replace(/recent/g, 'latest'));

        await assert.rejects(async () => {
            await vscode.commands.executeCommand(
                'vscode.executeDocumentRenameProvider', document.uri, at(0, 'orders'), 'select');
        }, 'a reserved name should be refused');
    }],

    ['Validate command should handle missing editor gracefully', async () => {
        // Close all editors
        await vscode.commands.executeCommand('workbench.action.closeAllEditors');

        assert.strictEqual(vscode.window.activeTextEditor, undefined);
        await assert.doesNotReject(async () => {
            await vscode.commands.executeCommand('gosqlx.validate');
        });
    }],
];
