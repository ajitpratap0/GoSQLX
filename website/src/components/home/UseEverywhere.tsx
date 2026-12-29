import Link from 'next/link';
import { FadeIn } from '@/components/ui/FadeIn';
import { ReproduceSnippet } from '@/components/home/ReproduceSnippet';
import { SectionHeading } from '@/components/home/SectionHeading';
import { Button } from '@/components/ui/Button';
import { PROJECT } from '@/data/metrics';

const MCP_TOOLS = [
  'parse_sql',
  'format_sql',
  'validate_sql',
  'lint_sql',
  'analyze_sql',
  'detect_injection',
  'list_dialects',
];

const MCP_ADD_COMMAND = 'claude mcp add --transport http gosqlx https://mcp.gosqlx.dev/mcp';
const CLI_INSTALL_COMMAND = 'go install github.com/ajitpratap0/GoSQLX/cmd/gosqlx@latest';

const EDITORS = [
  { name: 'Neovim', href: '/docs/integrations/neovim/' },
  { name: 'JetBrains', href: '/docs/integrations/jetbrains/' },
  { name: 'Any LSP editor', href: '/docs/integrations/lsp/' },
];

/** "Use it everywhere": the MCP server for AI assistants and the language server for editors. */
export function UseEverywhere() {
  return (
    <section aria-labelledby="everywhere-heading" className="home-section">
      <div className="home-width">
        <SectionHeading id="everywhere-heading" title="Use it everywhere">
          The same parser powers your Go code, your AI assistant and your editor.
        </SectionHeading>

        <div className="mt-10 grid gap-6 md:grid-cols-2">
          {/* AI assistants (MCP) */}
          <FadeIn viewport className="h-full min-w-0">
            <div className="glass h-full min-w-0 p-6 flex flex-col">
              <h3 className="text-xl font-semibold text-fg mb-2">AI assistants</h3>
              <p className="text-sm text-fg-muted mb-5">
                Connect {PROJECT.mcpToolCount} SQL tools to Claude, Cursor or any MCP client. No installation, no API key.
              </p>
              <ReproduceSnippet command={MCP_ADD_COMMAND} what="MCP install command" />
              <ul className="mt-4 flex flex-wrap gap-2" aria-label="MCP tools">
                {MCP_TOOLS.map((tool) => (
                  <li
                    key={tool}
                    className="text-xs font-mono text-fg-muted bg-fg/[0.03] border border-fg/[0.06] rounded-md px-2.5 py-1"
                  >
                    {tool}
                  </li>
                ))}
              </ul>
              <div className="-mb-3 mt-auto pt-3">
                <Link href="/docs/integrations/mcp/" className="link-arrow text-sm text-accent hover:underline inline-flex min-h-11 items-center">
                  MCP guide
                </Link>
              </div>
            </div>
          </FadeIn>

          {/* Editors (LSP) */}
          <FadeIn viewport delay={0.1} className="h-full min-w-0">
            <div className="glass h-full min-w-0 p-6 flex flex-col">
              <h3 className="text-xl font-semibold text-fg mb-2">Editors</h3>
              <p className="text-sm text-fg-muted mb-5">
                Real-time validation, formatting and linting as you type, across all {PROJECT.dialectCount} dialects,
                through the built-in language server (<code className="text-xs">gosqlx lsp</code>).
              </p>
              <div className="flex flex-wrap items-center gap-3">
                <Button
                  href="https://marketplace.visualstudio.com/items?itemName=ajitpratap0.gosqlx"
                  variant="primary"
                  external
                >
                  Install for VS Code
                </Button>
                <Button href="/vscode/" variant="ghost">
                  Extension details
                </Button>
              </div>
              <div className="mt-5">
                <ReproduceSnippet command={CLI_INSTALL_COMMAND} what="CLI install command" />
              </div>
              <ul className="-mb-3 mt-auto flex flex-wrap gap-x-6 pt-3">
                {EDITORS.map((e) => (
                  <li key={e.name}>
                    <Link
                      href={e.href}
                      className="link-arrow text-sm text-accent hover:underline inline-flex min-h-11 items-center"
                    >
                      {e.name} setup
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          </FadeIn>
        </div>
      </div>
    </section>
  );
}
