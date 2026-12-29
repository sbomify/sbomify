import { afterAll, describe, expect, it } from 'bun:test';
import * as Sentry from '@sentry/browser';
import { hideLinkSecrets, initSentry } from './sentry';

const TOKEN = '0b5c3f9e-6c1d-4b8e-9d7a-2f1e3c4b5a69';

describe('hideLinkSecrets', () => {
  it.each([
    [`/workspaces/accept_invite/${TOKEN}/`, '/workspaces/accept_invite/[redacted]/'],
    [
      `/login/?next=%2Fworkspaces%2Faccept_invite%2F${TOKEN}%2F`,
      '/login/?next=%2Fworkspaces%2Faccept_invite%2F[redacted]%2F',
    ],
    ['/onboarding/unsubscribe/MTI:1uAbCd:sIgNaTuRe_-x/', '/onboarding/unsubscribe/[redacted]/'],
    ['/accounts/confirm-email/MQ:1uAbCd:sIgNaTuRe/', '/accounts/confirm-email/[redacted]/'],
    ['/accounts/password/reset/key/1-cxyz-0123abcd/', '/accounts/password/reset/key/[redacted]/'],
    ['/accounts/password/reset/key/done/', '/accounts/password/reset/key/done/'],
    ['/public/workspace/AbC123/report/r/Xy-z_09abcDEF/?done=reply', '/public/workspace/AbC123/report/r/[redacted]/?done=reply'],
    ['/report/confirm/Xy-z_09abcDEF/', '/report/confirm/[redacted]/'],
    ['/api/v1/documents/abc/download/signed?format=json&token=secret&x=1', '/api/v1/documents/abc/download/signed?format=json&token=[redacted]&x=1'],
    [
      '/login/?next=%2Fdownload%2Fsigned%3Ftoken%3DeyJzIn0%253A1abc%253Asig%26x%3D1',
      '/login/?next=%2Fdownload%2Fsigned%3Ftoken%3D[redacted]%26x%3D1',
    ],
    [
      '/login/?next=%2fdownload%2fsigned%3fformat%3djson%26token%3dsecret-value&x=1',
      '/login/?next=%2fdownload%2fsigned%3fformat%3djson%26token%3d[redacted]&x=1',
    ],
    [
      '/login/?next=%2Flogin%2F%3Fnext%3D%252Fdownload%252Fsigned%253Ftoken%253DeyJzIn0%25253A1abc%2526x%253D1',
      '/login/?next=%2Flogin%2F%3Fnext%3D%252Fdownload%252Fsigned%253Ftoken%253D[redacted]%2526x%253D1',
    ],
    [
      '/login/?next=%2Flogin%2F%3Fnext%3D%252Fworkspaces%252Faccept_invite%252F0b5c3f9e-6c1d%252F%26x%3D1',
      '/login/?next=%2Flogin%2F%3Fnext%3D%252Fworkspaces%252Faccept_invite%252F[redacted]%252F%26x%3D1',
    ],
    [
      '/accounts/oidc/keycloak/login/callback/?state=St4te&session_state=s1&code=C0de.x-y',
      '/accounts/oidc/keycloak/login/callback/?state=[redacted]&session_state=s1&code=[redacted]',
    ],
    ['/integrations/oauth/slack/callback?code=C0de&state=St4te', '/integrations/oauth/slack/callback?code=[redacted]&state=[redacted]'],
    ['/workspaces/invite/abc123/', '/workspaces/invite/abc123/'],
    ['/api/v1/products?code=kept&state=kept', '/api/v1/products?code=kept&state=kept'],
  ])('%s', (address, expected) => {
    expect(hideLinkSecrets(`https://app.example.com${address}`)).toBe(`https://app.example.com${expected}`);
  });

  it('covers a query string kept without its question mark', () => {
    expect(hideLinkSecrets({ 'http.query': 'token=secret&x=1' })).toEqual({ 'http.query': 'token=[redacted]&x=1' });
  });

  it('leaves values that are not text alone', () => {
    const event = { timestamp: 1.5, level: 'error', tags: { a: true, b: null }, list: [1, 'x'] };
    expect(hideLinkSecrets(event)).toEqual(event);
  });
});

describe('initSentry', () => {
  const page = globalThis as unknown as { window?: object; fetch: typeof fetch };
  const original = { hadWindow: 'window' in page, window: page.window, fetch: page.fetch };

  afterAll(async () => {
    await Sentry.close(100);
    page.fetch = original.fetch;
    // Left behind as undefined, it would break specs that ask whether it exists.
    if (original.hadWindow) page.window = original.window;
    else delete page.window;
  });

  it('sends nothing that carries the secret in the page address', async () => {
    const address = `https://app.example.com/workspaces/accept_invite/${TOKEN}/`;
    const sent: string[] = [];
    page.window = {
      __SENTRY_CONFIG__: { dsn: 'https://public@example.invalid/1', release: '1' },
    };
    page.fetch = (async (_url: string, init?: RequestInit) => {
      sent.push(String(init?.body));
      return new Response();
    }) as unknown as typeof fetch;
    initSentry();

    Sentry.addBreadcrumb({ category: 'navigation', data: { from: address, to: '/dashboard' } });
    Sentry.captureException(new Error(`could not load ${address}`), {
      captureContext: { extra: { address } },
    });
    await Sentry.flush(100);

    const report = sent.find((body) => body.includes('could not load'));
    expect(report).toBeDefined();
    expect(report).not.toContain(TOKEN);
    expect(report).toContain('[redacted]');
  });
});
