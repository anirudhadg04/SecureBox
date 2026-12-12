import nodemailer, { Transporter } from 'nodemailer';

/**
 * Outbound email (password-reset links) over SMTP.
 *
 * Configured entirely from environment variables so credentials never live in source:
 *   SMTP_HOST, SMTP_PORT, SMTP_SECURE, SMTP_USER, SMTP_PASS, SMTP_FROM, APP_BASE_URL
 *
 * For Gmail: SMTP_HOST=smtp.gmail.com, SMTP_PORT=465, SMTP_SECURE=true, SMTP_USER=<gmail address>,
 * SMTP_PASS=<16-character Google App Password> (requires 2-Step Verification on the account).
 */

export interface MailMessage {
  to: string;
  subject: string;
  text: string;
  html: string;
}

export type MailSender = (message: MailMessage) => Promise<void>;

let transporter: Transporter | null = null;
let senderOverride: MailSender | null = null;

/** Test hook: replace the SMTP transport with a custom sender (pass null to restore). */
export function setMailSenderForTesting(sender: MailSender | null): void {
  senderOverride = sender;
}

export function isSmtpConfigured(): boolean {
  return !!(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS);
}

export function canSendMail(): boolean {
  return senderOverride !== null || isSmtpConfigured();
}

function getTransporter(): Transporter {
  if (!transporter) {
    const port = Number(process.env.SMTP_PORT) || 465;
    const secure = process.env.SMTP_SECURE !== undefined ? process.env.SMTP_SECURE === 'true' : port === 465;
    transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port,
      secure,
      // On port 587 (secure=false), refuse to send credentials unless STARTTLS succeeds.
      requireTLS: !secure,
      auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
      tls: { minVersion: 'TLSv1.2' },
    });
  }
  return transporter;
}

export async function sendMail(message: MailMessage): Promise<void> {
  if (senderOverride) {
    await senderOverride(message);
    return;
  }
  if (!isSmtpConfigured()) {
    throw new Error('SMTP is not configured');
  }
  const from = process.env.SMTP_FROM || `SecureBox <${process.env.SMTP_USER}>`;
  await getTransporter().sendMail({ from, ...message });
}

/** Public address of the Vercel deployment, used when Vercel gives no usable address. */
export const VERCEL_PUBLIC_URL = 'https://securebox-one.vercel.app';

const LOCAL_URL = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/i;

/**
 * The public address put into emailed links (no trailing slash). APP_BASE_URL wins, then
 * CLIENT_ORIGIN (Docker sets http://localhost:8081). On Vercel a localhost value is ignored, since
 * such a link could never be opened by the recipient, and the public Vercel address is used.
 * Never derived from the request's Host header, which a client controls and could point links
 * at a site of its choosing.
 */
export function getAppBaseUrl(env: NodeJS.ProcessEnv = process.env): string {
  const configured = [env.APP_BASE_URL, env.CLIENT_ORIGIN].filter((v): v is string => !!v);
  let base: string;
  if (env.VERCEL) {
    base = configured.find((v) => !LOCAL_URL.test(v)) || VERCEL_PUBLIC_URL;
  } else {
    base = configured[0] || 'http://localhost:3000';
  }
  return base.replace(/\/+$/, '');
}

/**
 * The token travels in the URL fragment (#...), which browsers never send to servers,
 * proxies, or in Referer headers, so it cannot end up in access logs.
 */
export function buildResetLink(rawToken: string): string {
  return `${getAppBaseUrl()}/#reset-token=${encodeURIComponent(rawToken)}`;
}

export function buildPasswordResetEmail(to: string, rawToken: string, ttlMinutes: number): MailMessage {
  const link = buildResetLink(rawToken);
  const text = [
    'A password reset was requested for your SecureBox account.',
    '',
    `Reset your password (link expires in ${ttlMinutes} minutes, single use):`,
    link,
    '',
    'Zero-knowledge notice: a new password restores sign-in, but vault keys wrapped with your old',
    'password can only be recovered with your recovery kit.',
    '',
    "If you didn't request this, ignore this email. Your password will not change.",
  ].join('\n');

  const html = `<!DOCTYPE html>
<html><body style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#f5f6f8;padding:24px;color:#1f2933">
  <div style="max-width:480px;margin:0 auto;background:#ffffff;border-radius:8px;padding:28px">
    <h2 style="margin-top:0">Reset your SecureBox password</h2>
    <p>A password reset was requested for your account.</p>
    <p style="text-align:center;margin:28px 0">
      <a href="${link}" style="background:#2563eb;color:#ffffff;padding:12px 22px;border-radius:6px;text-decoration:none;font-weight:600">Reset password</a>
    </p>
    <p style="font-size:13px;color:#52606d">This link expires in ${ttlMinutes} minutes and can be used once.</p>
    <p style="font-size:13px;color:#52606d"><strong>Zero-knowledge notice:</strong> a new password restores sign-in, but vault keys wrapped with your old password can only be recovered with your recovery kit.</p>
    <p style="font-size:13px;color:#52606d">If you didn't request this, ignore this email. Your password will not change.</p>
  </div>
</body></html>`;

  return { to, subject: 'Reset your SecureBox password', text, html };
}

/** Email-confirmation link; the token rides in the fragment for the same reason as reset links. */
export function buildVerificationLink(rawToken: string): string {
  return `${getAppBaseUrl()}/#verify-email=${encodeURIComponent(rawToken)}`;
}

export function buildVerificationEmail(to: string, rawToken: string, ttlHours: number): MailMessage {
  const link = buildVerificationLink(rawToken);
  const text = [
    'Welcome to SecureBox. Confirm this is your email address to start using your vault:',
    link,
    '',
    `The link expires in ${ttlHours} hours and can be used once.`,
    '',
    "If you didn't create a SecureBox account, ignore this email.",
  ].join('\n');

  const html = `<!DOCTYPE html>
<html><body style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#f5f6f8;padding:24px;color:#1f2933">
  <div style="max-width:480px;margin:0 auto;background:#ffffff;border-radius:8px;padding:28px">
    <h2 style="margin-top:0">Confirm your email</h2>
    <p>Welcome to SecureBox. Confirm this is your email address to start using your vault.</p>
    <p style="text-align:center;margin:28px 0">
      <a href="${link}" style="background:#2563eb;color:#ffffff;padding:12px 22px;border-radius:6px;text-decoration:none;font-weight:600">Confirm email</a>
    </p>
    <p style="font-size:13px;color:#52606d">This link expires in ${ttlHours} hours and can be used once.</p>
    <p style="font-size:13px;color:#52606d">If you didn't create a SecureBox account, ignore this email.</p>
  </div>
</body></html>`;

  return { to, subject: 'Confirm your SecureBox email', text, html };
}
