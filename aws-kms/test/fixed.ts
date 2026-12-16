/** The JWS the recorded responses sign: fixed, so that its signing input is the same at every run. */
export const FIXED_HEADER = { alg: 'ES256', typ: 'test+jwt' } as const;
export const FIXED_PAYLOAD = { iss: 'https://platform.example', purpose: 'recorded KMS signature', iat: 1765700000 };
