import React, { useState } from 'react';
import { LifeBuoy } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useModalA11y } from '../hooks/useModalA11y';
import { usePasswordResetAvailable } from '../hooks/usePasswordResetAvailable';
import { RecoveryKitDisplay } from './KeySecurityPanel';
import { Banner } from './common/Banner';

/**
 * Shown once, app-wide, whenever a new recovery code is issued: at sign-up and after a recovery
 * (which voids the old code). It cannot be dismissed with Escape or a backdrop click, because a
 * code nobody saved is no use. "Done" records the confirmation on the server; until then the kit
 * is shown as not set up, and an abandoned one is replaced automatically on a later unlock.
 */
export const RecoveryKitModal: React.FC = () => {
  const { pendingRecoveryKit, confirmPendingRecoveryKit } = useAuth();
  const dialogRef = useModalA11y<HTMLDivElement>();
  const [error, setError] = useState<string | null>(null);
  const resetEmailAvailable = usePasswordResetAvailable();
  if (!pendingRecoveryKit) return null;

  const confirm = async () => {
    setError(null);
    try {
      await confirmPendingRecoveryKit();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not confirm. Check your connection and try again.');
    }
  };

  return (
    <div className="modal-backdrop">
      <div ref={dialogRef} className="modal-card panel-card" role="dialog" aria-modal="true" aria-labelledby="recovery-kit-title">
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '8px' }}>
          <LifeBuoy size={22} aria-hidden="true" color="var(--sb-primary)" />
          <h3 id="recovery-kit-title" style={{ fontSize: '1.2rem', fontWeight: 700, margin: 0 }}>
            Save your recovery code
          </h3>
        </div>
        <p style={{ fontSize: '0.875rem', color: 'var(--sb-text-secondary)', margin: '0 0 12px' }}>
          Only you can unlock your files, so we can't reset access for you. If you ever reset your password, this code is how
          you get your files back.
        </p>
        {resetEmailAvailable === false && (
          <p style={{ fontSize: '0.8125rem', color: 'var(--sb-text-muted)', margin: '0 0 12px' }}>
            Password reset by email isn't set up on this site yet, so for now don't forget your password. Keep this code anyway:
            it is created once, now, and it is what will let you recover your files once password reset is available.
          </p>
        )}
        {error && <Banner variant="error">{error}</Banner>}
        <RecoveryKitDisplay kit={pendingRecoveryKit} onDone={confirm} />
      </div>
    </div>
  );
};
