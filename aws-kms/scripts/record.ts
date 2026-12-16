/**
 * Records the KMS responses the replay test uses. Run against a KMS endpoint (local-kms, or a real
 * account): PLENIPO_KMS_ENDPOINT=http://127.0.0.1:5006 npm run record
 * (docker run -p 5006:8080 nsmithuk/local-kms; moto 5.2 signs a DIGEST message as if it were RAW, so it cannot be used.)
 * It creates a P-256 signing key and an alias, signs one fixed JWS through awsKmsSigner and writes every call.
 */
import { writeFileSync } from 'node:fs';
import { CreateAliasCommand, CreateKeyCommand, KMSClient } from '@aws-sdk/client-kms';
import { signCompactJwt } from 'plenipo';
import { awsKmsSigner } from '../src/index.js';
import { FIXED_HEADER, FIXED_PAYLOAD } from '../test/fixed.js';

const endpoint = process.env.PLENIPO_KMS_ENDPOINT;
const kms = new KMSClient({
  region: 'eu-west-2',
  ...(endpoint ? { endpoint, credentials: { accessKeyId: 'test', secretAccessKey: 'test' } } : {}),
});
const key = await kms.send(new CreateKeyCommand({ KeySpec: 'ECC_NIST_P256', KeyUsage: 'SIGN_VERIFY', Description: 'plenipo-aws-kms recording' }));
const alias = `alias/plenipo-recording-${Date.now()}`;
await kms.send(new CreateAliasCommand({ AliasName: alias, TargetKeyId: key.KeyMetadata!.KeyId }));

const b64 = (v: unknown) => (v instanceof Uint8Array ? { $bytes: Buffer.from(v).toString('base64') } : v);
const calls: unknown[] = [];
const recording = {
  send: async (cmd: { constructor: { name: string }; input: Record<string, unknown> }) => {
    const output = (await kms.send(cmd as never)) as unknown as Record<string, unknown>;
    const { $metadata: _, ...rest } = output;
    calls.push({
      command: cmd.constructor.name,
      input: Object.fromEntries(Object.entries(cmd.input).filter(([, v]) => v !== undefined).map(([k, v]) => [k, b64(v)])),
      output: Object.fromEntries(Object.entries(rest).map(([k, v]) => [k, b64(v)])),
    });
    return output;
  },
};
const signer = await awsKmsSigner({ client: recording as never, keyId: alias });
const jws = await signCompactJwt(FIXED_PAYLOAD, FIXED_HEADER, signer);
writeFileSync(new URL('../test/fixtures/p256.json', import.meta.url), JSON.stringify({
  recordedWith: endpoint ? 'local-kms (nsmithuk/local-kms, AWS KMS emulator)' : 'AWS KMS', alias, calls, jws,
}, null, 2) + '\n');
console.log('recorded', calls.length, 'calls');
