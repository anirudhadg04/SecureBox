import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AlertCircle, AlertTriangle, Check, Info, X } from 'lucide-react';

export type ToastVariant = 'success' | 'error' | 'warning' | 'info';

export interface ToastOptions {
  title: string;
  message?: string;
  variant?: ToastVariant;
  /** Auto-dismiss delay in ms. 0 keeps the toast until closed. */
  duration?: number;
}

interface ToastItem extends Required<Omit<ToastOptions, 'message'>> {
  id: number;
  message?: string;
}

const TOAST_EVENT = 'securebox:toast';

/** Fire-and-forget toast. Decoupled through a window event so any component can call it. */
export function toast(options: ToastOptions): void {
  if (typeof window === 'undefined') return;
  window.dispatchEvent(new CustomEvent<ToastOptions>(TOAST_EVENT, { detail: options }));
}

const ICONS: Record<ToastVariant, React.ReactNode> = {
  success: <Check size={20} strokeWidth={3} aria-hidden="true" />,
  error: <AlertCircle size={20} aria-hidden="true" />,
  warning: <AlertTriangle size={20} aria-hidden="true" />,
  info: <Info size={20} aria-hidden="true" />,
};

const ToastCard: React.FC<{ item: ToastItem; onDismiss: (id: number) => void }> = ({ item, onDismiss }) => {
  const [leaving, setLeaving] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  const close = useCallback(() => {
    setLeaving(true);
    window.setTimeout(() => onDismiss(item.id), 220);
  }, [item.id, onDismiss]);

  useEffect(() => {
    if (item.duration > 0) timer.current = window.setTimeout(close, item.duration);
    return () => window.clearTimeout(timer.current);
  }, [item.duration, close]);

  return (
    <div
      className={`sb-toast is-${item.variant} ${leaving ? 'is-leaving' : ''}`}
      role={item.variant === 'error' ? 'alert' : 'status'}
      style={{ ['--toast-duration' as string]: `${item.duration}ms` }}
    >
      <span className="sb-toast-icon">{ICONS[item.variant]}</span>
      <div className="sb-toast-body">
        <div className="sb-toast-title">{item.title}</div>
        {item.message && <div className="sb-toast-message">{item.message}</div>}
      </div>
      <button type="button" className="sb-toast-close" onClick={close} aria-label="Dismiss notification">
        <X size={18} aria-hidden="true" />
      </button>
      {item.duration > 0 && <span className="sb-toast-progress" aria-hidden="true" />}
    </div>
  );
};

/** Mount once near the app root. Renders toasts stacked in the top-right corner. */
export const ToastViewport: React.FC = () => {
  const [items, setItems] = useState<ToastItem[]>([]);
  const nextId = useRef(1);

  useEffect(() => {
    const onToast = (e: Event) => {
      const detail = (e as CustomEvent<ToastOptions>).detail;
      if (!detail?.title) return;
      const item: ToastItem = {
        id: nextId.current++,
        title: detail.title,
        message: detail.message,
        variant: detail.variant ?? 'success',
        duration: detail.duration ?? 5000,
      };
      setItems((prev) => [...prev.slice(-3), item]);
    };
    window.addEventListener(TOAST_EVENT, onToast);
    return () => window.removeEventListener(TOAST_EVENT, onToast);
  }, []);

  const dismiss = useCallback((id: number) => {
    setItems((prev) => prev.filter((t) => t.id !== id));
  }, []);

  return (
    <div className="sb-toast-viewport" aria-live="polite">
      {items.map((item) => (
        <ToastCard key={item.id} item={item} onDismiss={dismiss} />
      ))}
    </div>
  );
};
