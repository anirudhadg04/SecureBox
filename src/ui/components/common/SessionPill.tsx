import React, { useEffect, useState } from 'react';

/** Top-bar glass pill: live clock, date and a secure-session indicator. */
export const SessionPill: React.FC<{ signedIn: boolean }> = ({ signedIn }) => {
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 15_000);
    return () => window.clearInterval(id);
  }, []);

  const time = now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const date = now.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' });

  return (
    <div className="session-pill">
      <span className={`session-pill-dot ${signedIn ? 'is-live' : ''}`} aria-hidden="true" />
      <span className="session-pill-state">{signedIn ? 'Secure session' : 'Guest mode'}</span>
      <span className="session-pill-sep" aria-hidden="true" />
      <time className="session-pill-time" dateTime={now.toISOString()}>
        {time}
        <span className="session-pill-date">{date}</span>
      </time>
    </div>
  );
};
