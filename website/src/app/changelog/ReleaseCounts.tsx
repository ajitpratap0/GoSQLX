import { CHANGE_KINDS, type ChangeCounts } from '@/lib/releases';

/** `4 breaking  25 performance  16 fixed`: how many entries a release has of each kind. */
export function ReleaseCounts({ changes, className = '' }: { changes: ChangeCounts; className?: string }) {
  const kinds = CHANGE_KINDS.filter((kind) => changes[kind]);
  if (kinds.length === 0) return null;
  return (
    <ul aria-label="Changes in this release" className={`flex flex-wrap gap-x-4 gap-y-1 text-xs ${className}`}>
      {kinds.map((kind) => (
        <li key={kind} className={kind === 'breaking' ? 'font-medium text-warn' : 'text-fg-subtle'}>
          <span className="stat-number">{changes[kind]}</span> {kind}
        </li>
      ))}
    </ul>
  );
}
