# Changelog

## 2.0.0

Post-quantum hybrid encryption by default, using RFC 9180 HPKE Base Mode with X-Wing (`ML-KEM-768` + `X25519`, IANA KEM `0x647a`), HKDF-SHA256 (`0x0001`) and ChaCha20Poly1305 (`0x0003`), via `@noble/post-quantum`.

- `generateKeys` now returns prefixed base64url X-Wing keys (`sb2pk_…` for the 1,216-byte public key and `sb2sk_…` for the 32-byte secret seed). Passing a secret key to `createSealer` or a public key to `createOpener` is now refused as `invalid_key`.
- v2 key ids are prefixed (`v2_<16 hex>`), and `encode` writes v2 values with the `sb2.` prefix (`sb2.<keyId>.<base64url>`).
- Full backwards compatibility for v1 values and keys: `createOpener` accepts legacy v1 X25519 secret keys in `secretKey` or `retiredSecretKeys`, `createSealer` still accepts legacy v1 public keys, `encode` and `decode` handle both `sb1.` and `sb2.`, and `reseal` upgrades stored v1 values onto a v2 key using the standard rotation workflow.
- Independent bidirectional oracle tests verify v2 against `@hpke/core`, `@hpke/hybridkem-x-wing` and `@hpke/chacha20poly1305`, alongside the existing `libsodium-wrappers` oracle and frozen v1 test vector.

## 1.0.5

The README starts with a runnable seal/open example and explains the boundary between the writer and the worker. Package metadata now points to the Fiscalbase repository and library website. The API and sealed format are unchanged.

## 1.0.4

From another review of the code. The format is the same.

- `reseal` gives the sealer copies of the opened value and of the context, and checks the result against its own. A sealer of your own that changed what it was handed could make 1.0.3 accept a value sealed for other bytes or another context.
- A sealed value's fields are read once, so an object whose fields are computed can't answer one thing when it is checked and another when it is used.
- A ciphertext shorter than 81 bytes, the shortest this library seals, is refused as `malformed` by `open`, `encode` and `decode`, where `open` used to report it as `corrupt`.
- A shared secret of all zeros is refused here as well as in noble.

## 1.0.3

The first release after 1.0.1: 1.0.2 was tagged and never reached npm, because the new publish workflow failed at its last step.

- The publish workflow runs the toolchain, publishes and creates the release in three jobs, each with only the permission it needs, and every action is pinned to a commit.
- `reseal` opens the value the sealer made with the opener's current key and compares it with the original before returning it. 1.0.1 read the key id on that value, which a sealer of your own could set to the current key while sealing with another, or for another context. A value `reseal` returns now always opens with the current key.

## 1.0.1

Fixes from a security review. The format is the same, and what 1.0.0 sealed on a little-endian machine, which is nearly every machine, still opens.

- `reseal` checks the value the sealer made, not the key id the sealer reports, so a sealer of your own or one that was changed can't leave values on a retired key. Sealers and openers are now frozen.
- A context with tens of thousands of parts no longer overflows the stack.
- An object that only names itself a `Uint8Array` is refused as a value and as a ciphertext.
- A key written in another base64 spelling of the same bytes is refused, as `decode` already did for sealed values.
- The box key is derived correctly on big-endian machines, where 1.0.0 would not have matched libsodium.
- Contexts no longer need `String.prototype.isWellFormed`, so older browsers work.
- The README says the key id is BLAKE2b with an 8-byte digest, not the first 8 bytes of a longer one, and that values sealed for the same context can be swapped for each other.

## 1.0.0

First version.

- `createSealer` seals a value with a public key and binds it to a context, the name of what it belongs to, given as one string or a list of parts.
- `createOpener` opens sealed values with the secret key, and with retired keys while values sealed with them remain.
- `reseal` moves a value onto the current key, for key rotation.
- `encode` and `decode` write a sealed value as one string and read it back.
- `generateKeys` makes a key pair.
