/**
 * OpenID4VP over the W3C Digital Credentials API (OpenID4VP 1.0, Appendix A): what changes when a web page or
 * a native app hands the mandate request to the wallet through the browser or the operating system, instead of
 * a QR code or an `openid4vp://` link.
 *
 * - The request is signed (`openid4vp-v1-signed`) and lists the origins it may be used from in
 *   `expected_origins`; the wallet compares them with the caller's origin, which the platform reports.
 * - The response goes back to the caller, encrypted to the verifier (`dc_api.jwt`), with no `response_uri` and
 *   no `state`.
 * - The key binding JWT is bound to `origin:<origin>`, "even for signed requests" (A.4), not to the client
 *   identifier: a request relayed by another page or app is answered for that page or app, and refused.
 *
 * The origins come from the platform's configuration (its web origins and the signing certificate hashes of its
 * Android apps), never from whoever asks for a request: a caller that could pick its own origin would get
 * answers bound to it, which removes the protection.
 *
 * Android supports it (Chrome 141+, and native apps through Credential Manager). iOS 26 accepts only
 * `org-iso-mdoc` over the Digital Credentials API, which has no transaction data: there the QR code or the
 * `openid4vp://` link stays the way.
 */

/** The only protocol Plenipo uses over the DC API: a signed request names and authenticates the verifier. */
export const DC_API_PROTOCOL = 'openid4vp-v1-signed';
/** Response mode of a DC API request: the response is encrypted to the verifier, as HAIP requires. */
export const DC_API_RESPONSE_MODE = 'dc_api.jwt';

/** Most origins a request may list: a platform has a few web origins and apps, not a directory. */
const MAX_ORIGINS = 16;
/** `android:apk-key-hash:` and the unpadded base64url SHA-256 of the app's signing certificate. */
const ANDROID_ORIGIN = /^android:apk-key-hash:[A-Za-z0-9_-]{43}$/;

/** What `navigator.credentials.get({ digital })` or Credential Manager takes. */
export interface DigitalCredentialRequest {
  requests: Array<{ protocol: typeof DC_API_PROTOCOL; data: { request: string } }>;
}

/** What the Digital Credentials API returns to the caller, to pass on to `handleDcApiMandateResponse`. */
export interface DcApiAnswer {
  protocol: string;
  data: Record<string, unknown>;
}

/**
 * Checks the origins a platform puts in `expected_origins`: https origins without path, query or fragment, and
 * Android app origins. Returns the problems, empty when the list is acceptable.
 */
export function dcApiOriginProblems(origins: unknown): string[] {
  if (!Array.isArray(origins) || origins.length === 0) return ['dcApi.origins must be a non-empty list'];
  if (origins.length > MAX_ORIGINS) return [`dcApi.origins lists more than ${MAX_ORIGINS} origins`];
  const problems: string[] = [];
  if (new Set(origins).size !== origins.length) problems.push('dcApi.origins lists an origin twice');
  for (const o of origins) {
    if (typeof o !== 'string') {
      problems.push('every origin must be a string');
    } else if (o.startsWith('android:')) {
      if (!ANDROID_ORIGIN.test(o)) problems.push(`${o} is not android:apk-key-hash:<base64url SHA-256>`);
    } else if (!isHttpsOrigin(o)) {
      problems.push(`${o} is not an https origin (scheme and host, no path)`);
    }
  }
  return problems;
}

/** An https origin exactly as a browser serialises it: `https://host[:port]`, lower case, no trailing slash. */
function isHttpsOrigin(o: string): boolean {
  let u: URL;
  try {
    u = new URL(o);
  } catch {
    return false;
  }
  return u.protocol === 'https:' && u.origin === o;
}

/** The audience a wallet writes for a DC API response from `origin` (OpenID4VP 1.0, A.4). */
export function dcApiAudience(origin: string): string {
  return `origin:${origin}`;
}
