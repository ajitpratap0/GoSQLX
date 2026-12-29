import fs from 'node:fs';
import path from 'node:path';
import { FadeIn } from '@/components/ui/FadeIn';
import { SectionHeading } from '@/components/home/SectionHeading';
import { CodeExamplesTabs, type ApiExample } from '@/components/home/CodeExamplesTabs';

// Each sample is a real `package main` under src/content/api-examples/<id>/main.go,
// so `go build ./...` and `go vet ./...` break CI if the public API drifts from
// what the homepage shows.
const EXAMPLES: { id: string; label: string }[] = [
  { id: 'parse', label: 'Parse' },
  { id: 'format', label: 'Format' },
  { id: 'transpile', label: 'Transpile' },
  { id: 'validate', label: 'Validate' },
  { id: 'lint', label: 'Lint' },
];

const EXAMPLES_DIR = path.join(process.cwd(), 'src', 'content', 'api-examples');

function loadExamples(): ApiExample[] {
  return EXAMPLES.map(({ id, label }) => ({
    id,
    label,
    code: fs.readFileSync(path.join(EXAMPLES_DIR, id, 'main.go'), 'utf-8').trimEnd(),
  }));
}

export function CodeExamples() {
  return (
    <section aria-labelledby="api-heading" className="home-section">
      <div className="home-width grid gap-10 lg:grid-cols-[18rem_1fr] lg:gap-16">
        <SectionHeading id="api-heading" title="Simple, powerful API">
          One package and one function call for each job.
        </SectionHeading>
        <FadeIn className="min-w-0">
          <CodeExamplesTabs examples={loadExamples()} />
        </FadeIn>
      </div>
    </section>
  );
}
