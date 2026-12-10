import React from 'react';
import { LifeBuoy } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useModalA11y } from '../hooks/useModalA11y';
import { RecoveryKitDisplay } from './KeySecurityPanel';

/**
 * Shown once, app-wide, whenever a new recovery code is issued: at sign-up and after a recovery
 * (which voids the old code). It cannot be dismissed with Escape or a backdrop click, because a
 * code nobody saved is no use; "Done" unlocks once the user confirms they stored it.
 */
export const RecoveryKitModal: React.FC = () => {
  const { pendingRecoveryKit, dismissPendingRecoveryKit } = useAuth();
  const dialogRef = useModalA11y<HTMLDivElement>();
  if (!pendingRecoveryKit) return null;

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
        <RecoveryKitDisplay kit={pendingRecoveryKit} onDone={dismissPendingRecoveryKit} />
      </div>
    </div>
  );
};
