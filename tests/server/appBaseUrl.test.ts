import { describe, expect, it } from 'vitest';
import { getAppBaseUrl } from '../../server/mailer';

describe('emailed link address', () => {
  it('prefers APP_BASE_URL, then CLIENT_ORIGIN', () => {
    expect(getAppBaseUrl({ APP_BASE_URL: 'https://box.example.com/', CLIENT_ORIGIN: 'http://localhost:3000' })).toBe('https://box.example.com');
    expect(getAppBaseUrl({ CLIENT_ORIGIN: 'http://localhost:5173' })).toBe('http://localhost:5173');
  });

  it("falls back to Vercel's production domain on Vercel, never to localhost", () => {
    expect(getAppBaseUrl({ VERCEL: '1', VERCEL_PROJECT_PRODUCTION_URL: 'securebox.vercel.app' })).toBe('https://securebox.vercel.app');
    expect(getAppBaseUrl({ VERCEL: '1', VERCEL_PROJECT_PRODUCTION_URL: 'securebox.vercel.app', APP_BASE_URL: 'https://custom.example' })).toBe('https://custom.example');
  });

  it('ignores the Vercel variable off Vercel, and defaults to the dev server', () => {
    expect(getAppBaseUrl({ VERCEL_PROJECT_PRODUCTION_URL: 'securebox.vercel.app' })).toBe('http://localhost:3000');
    expect(getAppBaseUrl({})).toBe('http://localhost:3000');
  });
});
