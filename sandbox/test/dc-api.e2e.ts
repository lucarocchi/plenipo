/**
 * The platform's Digital Credentials API flow (#117): the request page asks the platform for a request bound to
 * its own origin, a test wallet answers it as the browser would hand it over, and the page posts the answer back.
 */
import { decodeJwt } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestWallet, type TestWallet } from 'plenipo/testing';
import { SandboxAgentClient } from '../src/agent/client.js';
import { startSandbox, type Sandbox } from '../src/sandbox.js';

let sb: Sandbox;
let client: SandboxAgentClient;
let wallet: TestWallet;
let origin: string;

beforeAll(async () => {
  sb = await startSandbox({ ports: { dashboard: 0, pid: 0, wallet: 0, platform: 0, bank: 0 }, statusCacheSeconds: 1 });
  client = new SandboxAgentClient({ platform: sb.urls.platform, wallet: sb.urls.wallet, bank: sb.urls.bank, dashboard: sb.urls.dashboard });
  origin = sb.identities.platformOrigin;
  // A wallet of its own, holding a PID from the sandbox PID provider, stands in for the phone.
  wallet = await createTestWallet();
  const issued = await fetch(`${sb.urls.pid}/issue`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      person_id: 'dc-api-tester',
      holder_jwk: wallet.holderJwk,
      claims: { given_name: 'Giuseppe', family_name: 'Verdi', birthdate: '1980-01-01', nationality: 'IT' },
    }),
  });
  expect(issued.status).toBe(200);
  wallet.storePid(((await issued.json()) as { pid: string }).pid);
});

afterAll(async () => {
  await client?.close();
  await sb?.close();
});

async function newRequest(extra: { emandate?: boolean; profile?: 'it-wallet-1' } = {}): Promise<string> {
  const r = (await client.requestMandate({ agentName: 'DC API', preset: 'utilities', ...extra })) as { request_id: string };
  return r.request_id;
}

const post = (path: string, body?: unknown) =>
  fetch(`${sb.urls.platform}${path}`, {
    method: 'POST',
    headers: body === undefined ? {} : { 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

async function digitalRequest(id: string) {
  const res = await post(`/requests/${id}/dc-api`);
  expect(res.status).toBe(200);
  return ((await res.json()) as { digital: Parameters<TestWallet['respondDcApi']>[0] }).digital;
}

describe('mandate requests over the Digital Credentials API', () => {
  it('the request page offers the button, and no longer reloads by itself while the wallet is open', async () => {
    const id = await newRequest();
    const html = await (await fetch(`${sb.urls.platform}/requests/${id}`)).text();
    expect(html).toContain('id="dc-api" hidden');
    expect(html).toContain("userAgentAllowsProtocol('openid4vp-v1-signed')");
    // Without scripts the page still reloads; with them, the script decides.
    expect(html).toContain('<noscript><meta http-equiv="refresh" content="2"></noscript>');
    expect(html).not.toMatch(/<\/noscript>[^]*<meta http-equiv="refresh"/);
  });

  it('lists only the platform origin, whatever the caller sends, and keeps the QR code request as it was', async () => {
    const id = await newRequest();
    const res = await post(`/requests/${id}/dc-api`, { origin: 'https://phishing.example', origins: ['https://phishing.example'] });
    const { digital } = (await res.json()) as { digital: { requests: Array<{ protocol: string; data: { request: string } }> } };
    expect(digital.requests[0].protocol).toBe('openid4vp-v1-signed');
    const params = decodeJwt(digital.requests[0].data.request);
    expect(params.expected_origins).toEqual([origin]);
    expect(params.response_mode).toBe('dc_api.jwt');
    expect(params.response_uri).toBeUndefined();
    expect(params.client_id).toBe(`x509_san_dns:${new URL(origin).hostname}`);
    // Asked twice, the page gets the same request: one session per request.
    expect(await digitalRequest(id)).toEqual(digital);
    const qr = await fetch(`${sb.urls.platform}/request/${id}`);
    expect(decodeJwt(await qr.text()).response_uri).toBe(`${sb.urls.platform}/response/${id}`);
  });

  it('approves the mandate with the answer from the wallet, once', async () => {
    const id = await newRequest();
    const answer = await wallet.respondDcApi(await digitalRequest(id), origin);
    const ok = await post(`/requests/${id}/dc-api/response`, answer);
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ state: 'active' });
    const view = (await (await fetch(`${sb.urls.platform}/api/requests/${id}`)).json()) as { state: string; mandate_id: string };
    expect(view.state).toBe('active');
    const mandate = (await (await fetch(`${sb.urls.platform}/api/mandates/${view.mandate_id}`)).json()) as {
      state: string;
      principal: Record<string, unknown>;
      chain: { root: { presentation: string } };
    };
    expect(mandate.state).toBe('active');
    expect(mandate.principal).toMatchObject({ given_name: 'Giuseppe', family_name: 'Verdi' });
    // The root is bound to the page's origin, the way a bank sees it.
    const kb = mandate.chain.root.presentation.split('~').at(-1)!;
    expect(decodeJwt(kb).aud).toBe(`origin:${origin}`);
    // The sandbox bank accepts roots from this platform's origin too, as banks with acceptedRootAudiences must.
    const balance = await client.callTool(view.mandate_id, 'get_balance', {});
    expect(balance.decision).toBe('ALLOW');
    // The page now shows the result: no QR code or wallet links that would lead to a used request.
    const done = await (await fetch(`${sb.urls.platform}/requests/${id}`)).text();
    expect(done).toContain('approved');
    expect(done).not.toContain('<svg');
    expect(done).not.toContain('Open in the sandbox wallet');
    expect(done).not.toContain('id="dc-api"');
    // The same answer again, and then a request object fetched over the QR code way: both too late.
    expect((await post(`/requests/${id}/dc-api/response`, answer)).status).toBe(409);
    expect((await post(`/requests/${id}/dc-api`)).status).toBe(410);
    expect((await fetch(`${sb.urls.platform}/request/${id}`)).status).toBe(410);
  });

  it('a request approved with the QR code no longer takes an answer over the Digital Credentials API', async () => {
    const id = await newRequest();
    const answer = await wallet.respondDcApi(await digitalRequest(id), origin);
    const qr = (await wallet.respond(await (await fetch(`${sb.urls.platform}/request/${id}`)).text())) as Record<string, unknown>;
    const viaQr = await fetch(`${sb.urls.platform}/response/${id}`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(Object.entries(qr).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)])).toString(),
    });
    expect(viaQr.status).toBe(200);
    expect((await post(`/requests/${id}/dc-api/response`, answer)).status).toBe(409);
  });

  it('refuses an answer for another origin, a forged answer, and an answer before any request', async () => {
    const id = await newRequest();
    expect((await post(`/requests/${id}/dc-api/response`, { protocol: 'openid4vp-v1-signed', data: {} })).status).toBe(400);
    const digital = await digitalRequest(id);
    // The wallet refuses a page on another origin: what reaches the platform is an error, not a presentation.
    const elsewhere = await wallet.respondDcApi(digital, 'https://phishing.example');
    expect((await post(`/requests/${id}/dc-api/response`, elsewhere)).status).toBe(400);
    expect((await post(`/requests/${id}/dc-api/response`, { protocol: 'openid4vp-v1-unsigned', data: { response: 'x' } })).status).toBe(400);
    const view = (await (await fetch(`${sb.urls.platform}/api/requests/${id}`)).json()) as { state: string };
    expect(view.state).toBe('failed');
  });

  it('is not offered for e-mandates or the IT-Wallet profiles, which keep their own flows', async () => {
    for (const extra of [{ emandate: true }, { profile: 'it-wallet-1' as const }]) {
      const id = await newRequest(extra);
      expect((await post(`/requests/${id}/dc-api`)).status).toBe(404);
      const html = await (await fetch(`${sb.urls.platform}/requests/${id}`)).text();
      expect(html).not.toContain('id="dc-api"');
      expect(html).toContain('<meta http-equiv="refresh" content="2">');
    }
    expect((await post('/requests/unknown/dc-api')).status).toBe(404);
  });
});
