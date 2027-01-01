import { describe, test, expect, mock, beforeEach, afterAll } from 'bun:test';
import { craSharedMock } from './cra-shared.mock';

// No DOM here: the component only touches window.parseJsonScript and window.open.
const page = globalThis as unknown as { window?: object };
const ownWindow = !page.window;
const win = (page.window ??= {}) as {
  parseJsonScript?: (id: string) => unknown;
  open?: (url: string) => null;
};

mock.module('../../core/js/alpine-components', () => ({
  registerAlpineComponent: () => {},
}));
mock.module('../../core/js/csrf', () => ({
  getCsrfToken: () => 'test-csrf-token',
}));
const errors: string[] = [];
const successes: string[] = [];
mock.module('../../core/js/alerts', () => ({
  showError: (message: string) => errors.push(message),
  showSuccess: (message: string) => successes.push(message),
}));
mock.module('./cra-shared', () => craSharedMock({ getAssessmentId: () => 'a1' }));

const { craStep5 } = await import('./cra-step-5');

const signature = {
  signed_by: 'security@acme.test',
  issuer: 'https://accounts.google.com',
  signed_at: '2026-08-06T01:03:01+00:00',
};
const unsignedExport = {
  id: 'pkg-1',
  content_hash: 'abc',
  created_at: '2026-10-20T00:00:00Z',
  file_name: 'cra-package-acme-abc.zip',
  signature: null,
};

interface Call {
  url: string;
  init?: RequestInit;
}
let calls: Call[];
let opened: string[];
let signatureUrls: (string | null)[];
let signResponse: { ok: boolean; status: number; body: unknown };

function stubPage(lastExport: unknown): void {
  win.parseJsonScript = (id: string) =>
    id === 'step-data' ? { steps: {}, last_export: lastExport, overall_ready: true, export_available: true } : {};
}

function bundleFile(text: string): File {
  return new File([text], 'cra-package-acme-abc.zip.sigstore.json', { type: 'application/json' });
}

// A window left behind has no location, which breaks a later spec that reads one.
afterAll(() => {
  if (ownWindow) delete page.window;
});

beforeEach(() => {
  calls = [];
  opened = [];
  errors.length = 0;
  successes.length = 0;
  signatureUrls = ['https://s3/sig-1', 'https://s3/sig-2'];
  signResponse = { ok: true, status: 201, body: signature };
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    calls.push({ url, init });
    if (url.endsWith('/download')) {
      return { ok: true, json: async () => ({ download_url: 'https://s3/zip', signature_url: signatureUrls.shift() ?? null }) };
    }
    if (url.endsWith('/signature')) {
      return { ok: signResponse.ok, status: signResponse.status, json: async () => signResponse.body };
    }
    return { ok: true, json: async () => ({ data: { documents: {} } }) };
  }) as unknown as typeof fetch;
  win.open = (url: string) => {
    opened.push(url);
    return null;
  };
});

describe('craStep5 signing commands', () => {
  test('name the exported file', () => {
    stubPage(unsignedExport);
    const c = craStep5();
    c.init();
    expect(c.signCommand).toBe(
      'cosign sign-blob cra-package-acme-abc.zip --bundle cra-package-acme-abc.zip.sigstore.json',
    );
  });

  test('verification names the signer and issuer once signed', () => {
    stubPage({ ...unsignedExport, signature });
    const c = craStep5();
    c.init();
    expect(c.verifyCommand).toBe(
      'cosign verify-blob cra-package-acme-abc.zip --bundle cra-package-acme-abc.zip.sigstore.json' +
        " --certificate-identity 'security@acme.test' --certificate-oidc-issuer 'https://accounts.google.com'",
    );
    expect(c.issuerLabel(signature.issuer)).toBe('Google');
    expect(c.issuerLabel('https://gitlab.example.test')).toBe('https://gitlab.example.test');
  });
  test('quote a signer the shell would otherwise read as commands', () => {
    const identity = "https://github.com/acme/app/.github/workflows/sign.yml@refs/heads/a&b;c|d$(id)'e";
    stubPage({ ...unsignedExport, signature: { ...signature, signed_by: identity } });
    const c = craStep5();
    c.init();
    expect(c.verifyCommand).toBe(
      'cosign verify-blob cra-package-acme-abc.zip --bundle cra-package-acme-abc.zip.sigstore.json' +
        " --certificate-identity 'https://github.com/acme/app/.github/workflows/sign.yml@refs/heads/a&b;c|d$(id)'\"'\"'e'" +
        " --certificate-oidc-issuer 'https://accounts.google.com'",
    );
  });
});

describe('craStep5 signature upload', () => {
  test('sends the file as chosen, with the signer, and shows who signed', async () => {
    stubPage(unsignedExport);
    const c = craStep5();
    c.init();
    // Spacing and key order are the manufacturer's: the signature file is kept as they saved it.
    const file = bundleFile('{ "mediaType" : "application/vnd.dev.sigstore.bundle.v0.3+json" }\n');
    c.signFile = file;
    c.signForm.identity = ' security@acme.test ';
    c.signForm.issuer = 'https://accounts.google.com';

    await c.uploadSignature();

    const call = calls.find((x) => x.url === '/api/v1/compliance/cra/a1/export/pkg-1/signature');
    expect(call?.init?.method).toBe('POST');
    const form = call?.init?.body as FormData;
    expect(form).toBeInstanceOf(FormData);
    expect(await (form.get('bundle') as File).text()).toBe(await file.text());
    expect(form.get('identity')).toBe('security@acme.test');
    expect(form.get('issuer')).toBe('https://accounts.google.com');
    // The browser sets the multipart boundary; a JSON content type would break it.
    expect(new Headers(call?.init?.headers).get('Content-Type')).toBeNull();
    expect(c.lastExport?.signature).toEqual(signature);
    expect(errors).toEqual([]);
  });

  test("the server's reason is shown when it refuses", async () => {
    stubPage(unsignedExport);
    signResponse = { ok: false, status: 400, body: { error: 'The signature does not match this bundle.' } };
    const c = craStep5();
    c.init();
    c.signFile = bundleFile('{}');
    c.signForm.identity = 'security@acme.test';

    await c.uploadSignature();

    expect(errors).toEqual(['The signature does not match this bundle.']);
    expect(c.lastExport?.signature).toBeNull();
    expect(c.isSigning).toBe(false);
  });
});

describe('craStep5 signature download', () => {
  test('each click asks for a fresh signature URL', async () => {
    stubPage({ ...unsignedExport, signature });
    const c = craStep5();
    c.init();
    await c.downloadSignature();
    await c.downloadSignature();
    expect(calls.filter((x) => x.url === '/api/v1/compliance/cra/a1/export/pkg-1/download')).toHaveLength(2);
    expect(opened).toEqual(['https://s3/sig-1', 'https://s3/sig-2']);
  });

  test('an unsigned export offers nothing to download', async () => {
    stubPage(unsignedExport);
    const c = craStep5();
    c.init();
    await c.downloadSignature();
    expect(calls.some((x) => x.url.endsWith('/download'))).toBe(false);
  });
});

describe('craStep5 export', () => {
  const fresh = { ...unsignedExport, id: 'pkg-2', content_hash: 'def', file_name: 'cra-package-acme-def.zip' };
  // Another admin's export, newer than the one this page made.
  const other = { ...unsignedExport, id: 'pkg-3', content_hash: '123', file_name: 'cra-package-acme-123.zip' };

  function stubExport(packageResponse: { ok: boolean; body: unknown }): void {
    const base = globalThis.fetch;
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      if (url === '/api/v1/compliance/cra/a1/export') {
        calls.push({ url, init });
        return { ok: true, json: async () => ({ id: 'pkg-2' }) };
      }
      if (url === '/api/v1/compliance/cra/a1/step/5') {
        return { ok: true, json: async () => ({ step: 5, data: { last_export: other }, is_complete: false }) };
      }
      if (url === '/api/v1/compliance/cra/a1/export/pkg-2') {
        calls.push({ url, init });
        return { ok: packageResponse.ok, json: async () => packageResponse.body };
      }
      return base(url, init);
    }) as unknown as typeof fetch;
  }

  test('the card shows the package this export made, even when another export is newer', async () => {
    stubPage({ ...unsignedExport, signature });
    stubExport({ ok: true, body: fresh });
    const c = craStep5();
    c.init();

    await c.exportBundle();

    expect(c.lastExport?.id).toBe('pkg-2');
    expect(c.lastExport?.signature).toBeNull();
    expect(c.signCommand).toBe(
      'cosign sign-blob cra-package-acme-def.zip --bundle cra-package-acme-def.zip.sigstore.json',
    );
    expect(opened).toEqual(['https://s3/zip']);
  });

  test('when the new package cannot be loaded, nothing is left to sign the old ZIP with', async () => {
    stubPage(unsignedExport);
    stubExport({ ok: false, body: { error: 'Export package not found' } });
    const c = craStep5();
    c.init();
    c.signFile = bundleFile('{}');

    await c.exportBundle();

    expect(c.lastExport).toBeNull();
    expect(c.signFile).toBeNull();
    expect(errors).toEqual(['The export is ready, but this page could not load it. Reload the page to sign it.']);
  });

  test('when the proxy stops waiting, the page says how to get the bundle', async () => {
    stubPage(unsignedExport);
    globalThis.fetch = (async () => ({
      ok: false,
      status: 504,
      json: async () => JSON.parse('<html></html>'),
    })) as unknown as typeof fetch;
    const c = craStep5();
    c.init();

    await c.exportBundle();

    expect(errors).toEqual([
      'The bundle is taking a while to make. Reload this page in a few minutes to download it.',
    ]);
    expect(c.isExporting).toBe(false);
  });

  test('the last bundle can be downloaded again', async () => {
    stubPage(unsignedExport);
    const c = craStep5();
    c.init();

    expect(await c.downloadBundle('pkg-1')).toBe(true);

    expect(calls[calls.length - 1].url).toBe('/api/v1/compliance/cra/a1/export/pkg-1/download');
    expect(opened).toEqual(['https://s3/zip']);
  });
});

describe('craStep5 signature response', () => {
  test('a signature that lands after a new export stays with the package it was made for', async () => {
    stubPage(unsignedExport);
    const fresh = { ...unsignedExport, id: 'pkg-2', content_hash: 'def', file_name: 'cra-package-acme-def.zip' };
    let release!: () => void;
    const pending = new Promise<void>((resolve) => (release = resolve));
    const base = globalThis.fetch;
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      if (url.endsWith('/pkg-1/signature')) {
        await pending;
        return { ok: true, status: 201, json: async () => signature };
      }
      if (url === '/api/v1/compliance/cra/a1/export') return { ok: true, json: async () => ({ id: 'pkg-2' }) };
      if (url === '/api/v1/compliance/cra/a1/export/pkg-2') return { ok: true, json: async () => fresh };
      return base(url, init);
    }) as unknown as typeof fetch;
    const c = craStep5();
    c.init();
    c.signFile = bundleFile('{}');
    c.signForm.identity = 'security@acme.test';

    const upload = c.uploadSignature();
    await c.exportBundle();
    release();
    await upload;

    expect(c.lastExport?.id).toBe('pkg-2');
    expect(c.lastExport?.signature).toBeNull();
  });
});
