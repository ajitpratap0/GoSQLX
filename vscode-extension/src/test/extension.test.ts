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

    ['Validate command should handle missing editor gracefully', async () => {
        // Close all editors
        await vscode.commands.executeCommand('workbench.action.closeAllEditors');

        assert.strictEqual(vscode.window.activeTextEditor, undefined);
        await assert.doesNotReject(async () => {
            await vscode.commands.executeCommand('gosqlx.validate');
        });
    }],
];
