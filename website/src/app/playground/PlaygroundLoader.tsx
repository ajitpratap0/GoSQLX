'use client';
import dynamic from 'next/dynamic';
import { WasmErrorBoundary } from '@/components/playground/WasmErrorBoundary';

// The frame keeps its place while the editor's code loads.
const Playground = dynamic(
  () => import('@/components/playground/Playground'),
  {
    ssr: false,
    loading: () => <div className="h-full min-h-[42rem] rounded-xl border border-code-border bg-pane-bg lg:min-h-0" />,
  }
);

export default function PlaygroundLoader() {
  return (
    <WasmErrorBoundary>
      <Playground />
    </WasmErrorBoundary>
  );
}
