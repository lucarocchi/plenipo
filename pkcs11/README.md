# plenipo-pkcs11

A [Plenipo](../README.md) signer whose private key stays in an HSM or token reached through PKCS#11. It
returns an `ExternalSigner`, accepted wherever Plenipo signs: delegations, invocations, request objects,
status lists and audit log records.

```ts
import { pkcs11Signer } from 'plenipo-pkcs11';

const signer = await pkcs11Signer({
  module: '/usr/lib/softhsm/libsofthsm2.so', // the PKCS#11 library of your HSM
  token: 'plenipo',
  keyLabel: 'platform', // or keyId: '01', or both
  pin: process.env.HSM_PIN!, // from your secrets store, never from a file in the repository
});
// ... sign
await signer.close();
```

- The key: an EC key on P-256 (`CKA_EC_PARAMS` is the OID of prime256v1) with `CKA_SIGN`, and its public key
  object on the token with the same label and/or id. Any other key is refused when the signer is built.
  Signatures are ES256.
- Calls: when the signer is built, one session and a user login, then the public key is read once from
  `CKA_EC_POINT`. One `C_SignInit` and `C_Sign` with `CKM_ECDSA` per signature, over the SHA-256 digest of
  the signing input, computed here; the token returns r‖s, the form JWS uses. Every signature is checked
  against the public key before Plenipo uses it.
- The key must be the only one that matches `keyLabel` and/or `keyId`.
- Signatures on one signer run one at a time, as a PKCS#11 session holds one operation. For more in
  parallel, build more signers on the same key.
- `close()` closes the session. Signers built on the same module share the loaded library, which is
  finalized when the last of them is closed. If something else in the process initialized the library, it
  is left initialized.
- No `kid` in the JWS header unless you pass `kid`.

`plenipo` is a peer dependency. `pkcs11js` is a native module, built from source when the package is
installed: it needs a C++ toolchain (`build-essential` and Python on Linux, the Xcode command line tools on
macOS). Tested on Node 22 and 24, on Linux with SoftHSM2 in CI and on macOS. See
[docs/integration.md, section 9](../docs/integration.md#9-keys-in-a-kms-or-hsm).

## Tests

`npm test` runs the checks that need no PKCS#11 library. With one, the tests make their own SoftHSM
configuration and token in a temporary directory (no token on the machine is read or changed), then sign
for real, check that P-384, RSA and keys without `CKA_SIGN` are refused, and run an invocation and a
delegation through `verifyAuthorization`:

```sh
apt install softhsm2   # or: brew install softhsm
PLENIPO_TEST_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so npm test
# macOS with Homebrew: PLENIPO_TEST_PKCS11_MODULE=$(brew --prefix)/lib/softhsm/libsofthsm2.so npm test
```
