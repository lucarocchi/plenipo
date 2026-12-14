import { createHash, createPublicKey } from 'node:crypto';
import { GetPublicKeyCommand, SignCommand, type KMSClient } from '@aws-sdk/client-kms';
import { externalSignerFromDer, type ExternalSigner } from 'plenipo';

export interface AwsKmsSignerOptions {
  /** A KMS client from `@aws-sdk/client-kms`, configured with the region and credentials to use. */
  client: Pick<KMSClient, 'send'>;
  /** The key: its id, its ARN, an alias name (`alias/plenipo-platform`) or an alias ARN. */
  keyId: string;
  /**
   * The `kid` put in the JWS header, when the call site does not set one. None by default: the key ARN names
   * the AWS account, so it is not used unless you pass it.
   */
  kid?: string;
  /** Grant tokens, when access to the key comes from a grant that may not have propagated yet. */
  grantTokens?: string[];
}

/**
 * An ES256 signer for an AWS KMS key with key spec ECC_NIST_P256 and key usage SIGN_VERIFY, accepted wherever
 * Plenipo signs: delegations, invocations, request objects, status lists, audit log records.
 *
 * Reads the public key once (kms:GetPublicKey) and refuses any other kind of key; every signature is one
 * kms:Sign call. The signing input is hashed here and sent as a digest, so its size is not bound by the
 * 4096-byte limit on raw messages. An alias is resolved once, to the key it names now: if the alias is later
 * moved to another key, this signer keeps signing with the key whose public key it read.
 */
export async function awsKmsSigner(opts: AwsKmsSignerOptions): Promise<ExternalSigner> {
  const { client, grantTokens } = opts;
  const pub = await client.send(new GetPublicKeyCommand({ KeyId: opts.keyId, GrantTokens: grantTokens }));
  // CustomerMasterKeySpec is the deprecated name of KeySpec; AWS returns both, some emulators only the old one.
  const keySpec = pub.KeySpec ?? pub.CustomerMasterKeySpec;
  if (keySpec !== 'ECC_NIST_P256') throw new Error(`KMS key ${opts.keyId} has key spec ${keySpec}; Plenipo signs ES256 and needs ECC_NIST_P256`);
  if (pub.KeyUsage !== 'SIGN_VERIFY') throw new Error(`KMS key ${opts.keyId} has key usage ${pub.KeyUsage}, not SIGN_VERIFY`);
  if (!pub.SigningAlgorithms?.includes('ECDSA_SHA_256')) throw new Error(`KMS key ${opts.keyId} does not allow ECDSA_SHA_256`);
  if (!pub.PublicKey || !pub.KeyId) throw new Error(`KMS returned no public key for ${opts.keyId}`);
  const jwk = createPublicKey({ key: Buffer.from(pub.PublicKey), format: 'der', type: 'spki' }).export({ format: 'jwk' });
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) throw new Error(`KMS public key for ${opts.keyId} is not a P-256 key`);
  const keyArn = pub.KeyId;
  return externalSignerFromDer({
    alg: 'ES256',
    kid: opts.kid,
    // With the public key declared, Plenipo checks every signature before it is used.
    publicJwk: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y },
    signDer: async (signingInput) => {
      const out = await client.send(new SignCommand({
        KeyId: keyArn,
        Message: createHash('sha256').update(signingInput).digest(),
        MessageType: 'DIGEST',
        SigningAlgorithm: 'ECDSA_SHA_256',
        GrantTokens: grantTokens,
      }));
      if (!out.Signature) throw new Error(`KMS returned no signature for ${keyArn}`);
      return out.Signature;
    },
  });
}
