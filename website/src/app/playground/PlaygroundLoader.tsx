'use client';
import Playground from '@/components/playground/Playground';
import { WasmErrorBoundary } from '@/components/playground/WasmErrorBoundary';

export default function PlaygroundLoader() {
  return (
    <WasmErrorBoundary>
      <Playground />
    </WasmErrorBoundary>
  );
}
