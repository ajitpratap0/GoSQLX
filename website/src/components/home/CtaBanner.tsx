import { Button } from '@/components/ui/Button';
import { SectionHeading } from '@/components/home/SectionHeading';
import { ReproduceSnippet } from '@/components/home/ReproduceSnippet';

export function CtaBanner() {
  return (
    <section aria-labelledby="start-heading" className="home-section">
      <div className="home-width grid items-end gap-8 lg:grid-cols-2 lg:gap-6">
        <SectionHeading id="start-heading" title="Ready to parse SQL at the speed of Go?">
          Add the module, then parse your first query.
        </SectionHeading>
        <div className="reveal min-w-0">
          <ReproduceSnippet command="go get github.com/ajitpratap0/GoSQLX" what="install command" />
          <div className="mt-4 flex flex-wrap gap-3">
            <Button href="/docs/getting-started" variant="primary">
              Get Started
            </Button>
            <Button href="/playground" variant="ghost">
              Try Playground
            </Button>
          </div>
        </div>
      </div>
    </section>
  );
}
