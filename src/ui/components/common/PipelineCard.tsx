import React from 'react';
import { FileUp, KeyRound, ShieldCheck, Fingerprint, FileDown, Unlock } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';

type Mode = 'encrypt' | 'decrypt';

const STEPS: Record<Mode, Array<{ Icon: LucideIcon; title: string; sub: string }>> = {
  encrypt: [
    { Icon: FileUp, title: 'Select', sub: 'Files stay in this tab' },
    { Icon: KeyRound, title: 'Generate key', sub: 'Random 256-bit key' },
    { Icon: ShieldCheck, title: 'Seal', sub: 'AES-256-GCM in-browser' },
    { Icon: Fingerprint, title: 'Fingerprint', sub: 'SHA-256 integrity tag' },
  ],
  decrypt: [
    { Icon: FileUp, title: 'Load .sbox', sub: 'Read locally' },
    { Icon: KeyRound, title: 'Provide key', sub: 'Never uploaded' },
    { Icon: Fingerprint, title: 'Verify', sub: 'GCM tag + SHA-256' },
    { Icon: Unlock, title: 'Restore', sub: 'Original bytes back' },
  ],
};

/** "How it works" widget: a glowing four-step pipeline under the encrypt/decrypt panels. */
export const PipelineCard: React.FC<{ mode: Mode }> = ({ mode }) => (
  <section className="pipeline-card" aria-label={`How ${mode}ion works`}>
    <div className="pipeline-head">
      <span className="pipeline-eyebrow">How it works</span>
      <span className="pipeline-badge">
        <FileDown size={13} aria-hidden="true" />
        Zero-knowledge
      </span>
    </div>
    <ol className="pipeline-steps">
      {STEPS[mode].map(({ Icon, title, sub }, i) => (
        <li key={title} className="pipeline-step" style={{ ['--i' as string]: i }}>
          <span className="pipeline-node" aria-hidden="true">
            <Icon size={20} />
          </span>
          <span className="pipeline-step-text">
            <span className="pipeline-step-title">
              <span className="pipeline-step-num">0{i + 1}</span>
              {title}
            </span>
            <span className="pipeline-step-sub">{sub}</span>
          </span>
        </li>
      ))}
    </ol>
  </section>
);
