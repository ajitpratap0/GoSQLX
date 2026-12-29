import Link from 'next/link';
import demo from '@/generated/vscode-demo.json';
import { Button } from '@/components/ui/Button';
import { HighlightedCode } from '@/components/ui/CodeBlock';
import { SectionHeading } from '@/components/home/SectionHeading';
import { EditorTour } from '@/components/vscode/EditorTour';
import { ScrollIn } from '@/components/vscode/ScrollIn';
import { PROJECT } from '@/data/metrics';

const MARKETPLACE = 'https://marketplace.visualstudio.com/items?itemName=ajitpratap0.gosqlx';
const INSTALL = 'code --install-extension ajitpratap0.gosqlx';

const SETTINGS_JSON = `{
  "gosqlx.dialect": "postgresql",
  "editor.formatOnSave": true
}`;

const SETTINGS = [
  {
    name: 'gosqlx.dialect',
    text: `Which SQL grammar to check against. It starts as generic; the ${demo.extension.dialects.length} choices include ${PROJECT.dialectCount} databases with their own grammar.`,
  },
  {
    name: 'gosqlx.executablePath',
    text: 'Use your own gosqlx build instead of the bundled one.',
  },
  {
    name: 'gosqlx.forcePathLookup',
    text: 'Skip the bundled binary and take gosqlx from your PATH.',
  },
];

function InstallButton() {
  return (
    <Button variant="primary" href={MARKETPLACE} external aria-label="Install Extension (opens in new tab)">
      Install Extension
    </Button>
  );
}

export function VscodeContent() {
  return (
    <>
      <section className="home-width pb-12 pt-10 sm:pb-16 sm:pt-16">
        <div className="grid gap-x-16 gap-y-6 lg:grid-cols-[1.25fr_1fr] lg:items-end">
          <h1 className="text-display font-bold text-fg text-balance" style={{ letterSpacing: '-0.035em' }}>
            GoSQLX for VS Code
          </h1>
          <div>
            <p className="max-w-xl text-base text-fg-muted text-pretty sm:text-lg">
              Your editor checks, explains, completes and formats SQL as you write it. The parser runs on your machine.
            </p>
            <div className="mt-6 flex flex-wrap items-center gap-3">
              <InstallButton />
              <Button variant="ghost" href="/docs/integrations/vscode">
                Read the docs
              </Button>
            </div>
          </div>
        </div>
      </section>

      <section aria-labelledby="tour-heading" className="home-section">
        <EditorTour>
          <SectionHeading id="tour-heading" title="One query, from typo to tidy">
            Everything the editor shows comes from the extension&apos;s own language server.
          </SectionHeading>
        </EditorTour>
      </section>

      <section aria-labelledby="settings-heading" className="home-section">
        <ScrollIn className="home-width grid gap-10 lg:grid-cols-2 lg:gap-16">
          <div className="min-w-0">
            <SectionHeading id="settings-heading" title="Tell it which database you use">
              Set the dialect for a project in <code className="text-[0.9em]">.vscode/settings.json</code>.
            </SectionHeading>
            <div className="mt-10">
              <HighlightedCode code={SETTINGS_JSON} lang="json" label="Example settings.json" />
            </div>
          </div>
          <dl className="border-t border-border lg:self-end">
            {SETTINGS.map((s) => (
              <div key={s.name} className="border-b border-border py-5">
                <dt className="font-mono text-sm text-fg">{s.name}</dt>
                <dd className="mt-1 text-sm leading-6 text-fg-muted">{s.text}</dd>
              </div>
            ))}
          </dl>
        </ScrollIn>
      </section>

      <section aria-labelledby="install-heading" className="home-section">
        <ScrollIn className="home-width grid items-end gap-8 lg:grid-cols-2 lg:gap-16">
          <SectionHeading id="install-heading" title="Install it and open a .sql file">
            You need VS Code {demo.extension.minVSCode} or later. The gosqlx binary is included for Linux and macOS (Intel and ARM)
            and for Windows on Intel, so there is no Go to install.
          </SectionHeading>
          <div className="min-w-0">
            <HighlightedCode code={INSTALL} lang="bash" label="Install command" />
            <div className="mt-4 flex flex-wrap items-center gap-x-6 gap-y-3">
              <InstallButton />
              <Link href="/docs/integrations/lsp" className="link-arrow inline-flex min-h-11 items-center text-sm text-accent hover:underline">
                Using another editor
              </Link>
            </div>
          </div>
        </ScrollIn>
      </section>
    </>
  );
}
