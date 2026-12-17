import { createHash } from 'node:crypto';
import pkcs11js from 'pkcs11js';
import type { Handle, PKCS11, Template } from 'pkcs11js';
import type { ExternalSigner } from 'plenipo';
import { p256Jwk, uncompressedPoint } from './point.js';

export interface Pkcs11SignerOptions {
  /** Path of the PKCS#11 library of the HSM or token, for example `/usr/lib/softhsm/libsofthsm2.so`. */
  module: string;
  /** Label of the token that holds the key. */
  token: string;
  /** User PIN of the token. Read it from where you keep secrets: never from a file in the repository. */
  pin: string;
  /** `CKA_LABEL` of the key. Give `keyLabel`, `keyId` or both; the key must be the only one that matches. */
  keyLabel?: string;
  /** `CKA_ID` of the key, in hex, as `pkcs11-tool --id` takes it (`01`, `a1b2`). */
  keyId?: string;
  /** The `kid` put in the JWS header, when the call site does not set one. None by default. */
  kid?: string;
}

export interface Pkcs11Signer extends ExternalSigner {
  readonly publicJwk: NonNullable<ExternalSigner['publicJwk']>;
  /**
   * Closes the signer's session. The library is finalized when the last signer that uses it is closed, if
   * it was this package that initialized it. A closed signer refuses to sign.
   */
  close(): Promise<void>;
}

const P256_OID = Buffer.from('06082a8648ce3d030107', 'hex'); // DER of 1.2.840.10045.3.1.7, the curve P-256

/** One loaded library per module path, shared by the signers that use it and finalized after the last one. */
const loaded = new Map<string, { lib: PKCS11; users: number; finalize: boolean }>();

function openModule(path: string): PKCS11 {
  const known = loaded.get(path);
  if (known) {
    known.users++;
    return known.lib;
  }
  const lib = new pkcs11js.PKCS11();
  lib.load(path);
  let finalize = true;
  try {
    lib.C_Initialize();
  } catch (e) {
    // Initialized elsewhere in this process: use it, and leave finalizing to whoever initialized it.
    if (!isCode(e, pkcs11js.CKR_CRYPTOKI_ALREADY_INITIALIZED)) {
      lib.close();
      throw e;
    }
    finalize = false;
  }
  loaded.set(path, { lib, users: 1, finalize });
  return lib;
}

function closeModule(path: string): void {
  const known = loaded.get(path);
  if (!known || --known.users > 0) return;
  loaded.delete(path);
  if (known.finalize) known.lib.C_Finalize();
  known.lib.close();
}

function isCode(e: unknown, code: number): boolean {
  return e instanceof Error && (e as { code?: unknown }).code === code;
}

function findOne(lib: PKCS11, session: Handle, template: Template, what: string): Handle {
  lib.C_FindObjectsInit(session, template);
  let found: Handle[];
  try {
    found = lib.C_FindObjects(session, 2);
  } finally {
    lib.C_FindObjectsFinal(session);
  }
  if (found.length === 0) throw new Error(`no ${what}`);
  if (found.length > 1) throw new Error(`more than one ${what}: give keyLabel and keyId to tell them apart`);
  return found[0];
}

function attribute(lib: PKCS11, session: Handle, object: Handle, type: number): Buffer {
  return lib.C_GetAttributeValue(session, object, [{ type }])[0].value;
}

/** A CK_ULONG attribute, in the byte order and width of this machine. */
function ulong(value: Buffer): number {
  return value.length === 8 ? Number(value.readBigUInt64LE()) : value.readUInt32LE();
}

/**
 * An ES256 signer for a P-256 key held in an HSM or token reached through PKCS#11, accepted wherever Plenipo
 * signs: delegations, invocations, request objects, status lists, audit log records.
 *
 * Opens one session on the token and logs in with the PIN, finds the private key and its public key by label
 * and/or id, and refuses any key that is not EC on P-256. The public key is read once, from `CKA_EC_POINT`,
 * and declared as `publicJwk`, so Plenipo checks every signature against it. Each signature is `CKM_ECDSA`
 * over the SHA-256 digest of the signing input, computed here; the token returns r‖s, the JWS form.
 * Signatures on one signer run one at a time, since a PKCS#11 session holds one operation.
 */
export async function pkcs11Signer(opts: Pkcs11SignerOptions): Promise<Pkcs11Signer> {
  if (opts.keyLabel === undefined && opts.keyId === undefined) throw new Error('give keyLabel, keyId or both');
  if (opts.keyId !== undefined && !/^(?:[0-9a-fA-F]{2})+$/.test(opts.keyId)) throw new Error('keyId must be hex');
  const key = [opts.keyLabel !== undefined && `label "${opts.keyLabel}"`, opts.keyId !== undefined && `id ${opts.keyId}`]
    .filter(Boolean).join(' and ');
  const select = (cls: number): Template => [
    { type: pkcs11js.CKA_CLASS, value: cls },
    ...(opts.keyLabel !== undefined ? [{ type: pkcs11js.CKA_LABEL, value: opts.keyLabel }] : []),
    ...(opts.keyId !== undefined ? [{ type: pkcs11js.CKA_ID, value: Buffer.from(opts.keyId, 'hex') }] : []),
  ];

  const lib = openModule(opts.module);
  let session: Handle | undefined;
  try {
    // The label is padded to 32 bytes: with spaces, as PKCS#11 says, or with NULs by some tools.
    const slots = lib.C_GetSlotList(true).filter((s) => lib.C_GetTokenInfo(s).label.replace(/[ \0]+$/, '') === opts.token);
    if (slots.length === 0) throw new Error(`no token labelled "${opts.token}" in ${opts.module}`);
    if (slots.length > 1) throw new Error(`more than one token labelled "${opts.token}" in ${opts.module}`);
    session = lib.C_OpenSession(slots[0], pkcs11js.CKF_SERIAL_SESSION);
    try {
      lib.C_Login(session, pkcs11js.CKU_USER, opts.pin);
    } catch (e) {
      // Login is per token and application: another session of this process may have logged in already.
      if (!isCode(e, pkcs11js.CKR_USER_ALREADY_LOGGED_IN)) throw e;
    }

    const priv = findOne(lib, session, select(pkcs11js.CKO_PRIVATE_KEY), `private key with ${key} on token "${opts.token}"`);
    const pub = findOne(lib, session, select(pkcs11js.CKO_PUBLIC_KEY), `public key with ${key} on token "${opts.token}"`);
    for (const [object, which] of [[priv, 'private'], [pub, 'public']] as const) {
      if (ulong(attribute(lib, session, object, pkcs11js.CKA_KEY_TYPE)) !== pkcs11js.CKK_EC
        || !attribute(lib, session, object, pkcs11js.CKA_EC_PARAMS).equals(P256_OID)) {
        throw new Error(`the ${which} key with ${key} is not a P-256 key; Plenipo signs ES256`);
      }
    }
    if (!attribute(lib, session, priv, pkcs11js.CKA_SIGN).readUInt8(0)) {
      throw new Error(`the private key with ${key} does not allow signing (CKA_SIGN is false)`);
    }
    const publicJwk = p256Jwk(uncompressedPoint(attribute(lib, session, pub, pkcs11js.CKA_EC_POINT)));

    const s = session;
    let closed = false;
    let queue: Promise<unknown> = Promise.resolve();
    return {
      alg: 'ES256',
      kid: opts.kid,
      publicJwk,
      sign(signingInput: Uint8Array): Promise<Uint8Array> {
        if (closed) return Promise.reject(new Error('the PKCS#11 signer is closed'));
        const digest = createHash('sha256').update(signingInput).digest();
        const run = async () => {
          lib.C_SignInit(s, { mechanism: pkcs11js.CKM_ECDSA }, priv);
          return new Uint8Array(await lib.C_SignAsync(s, digest, Buffer.alloc(64)));
        };
        const next = queue.then(run, run);
        queue = next.catch(() => undefined);
        return next;
      },
      async close() {
        if (closed) return;
        closed = true;
        await queue;
        try {
          lib.C_CloseSession(s);
        } finally {
          closeModule(opts.module);
        }
      },
    };
  } catch (e) {
    if (session) {
      try {
        lib.C_CloseSession(session);
      } catch {
        // the error that matters is the one being thrown
      }
    }
    closeModule(opts.module);
    throw e;
  }
}
