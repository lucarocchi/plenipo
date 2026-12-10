/**
 * Compile-time checks of MandateRequestOptions: a QR code or link request needs responseUri, a Digital
 * Credentials API request may not have one. `tsc --noEmit` (npm run typecheck) fails if a @ts-expect-error
 * line compiles; the runtime refusals of the same mixes are in dc-api.test.ts.
 */
import { describe, expect, it } from 'vitest';
import type { Mandate, MandateRequestOptions } from '../src/index.js';

const mandate = {} as Mandate;
const clientId = 'x509_san_dns:platform.example';
const dcApi = { origins: ['https://platform.example'] };

describe('MandateRequestOptions', () => {
  it('takes either a responseUri or dcApi, not both and not neither', () => {
    const qr: MandateRequestOptions = { mandate, clientId, responseUri: 'https://platform.example/response' };
    const digital: MandateRequestOptions = { mandate, clientId, dcApi };
    // @ts-expect-error a QR code or link request without responseUri
    const neither: MandateRequestOptions = { mandate, clientId };
    // @ts-expect-error a Digital Credentials API request with a responseUri
    const both: MandateRequestOptions = { mandate, clientId, dcApi, responseUri: 'https://platform.example/response' };
    expect([qr, digital, neither, both]).toHaveLength(4);
  });
});
