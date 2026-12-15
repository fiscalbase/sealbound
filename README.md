<p align="center">
  <a href="https://fiscalbase.io/open-source/sealbound"><img src="https://assets.fiscalbase.io/packages/sealbound/banner.svg" alt="sealbound · Fiscalbase" width="100%"></a>
</p>

# sealbound

[Package website](https://fiscalbase.io/open-source/sealbound)

Your API can store a secret it can’t read back. Seal the value with a public key, save it in your database, and let a separate worker open it with the secret key and the original record’s context. **Post-quantum secure by default since v2** using hybrid X-Wing (`ML-KEM-768` + `X25519`) inside RFC 9180 HPKE Base Mode, with seamless rotation from legacy v1 keys.

[![npm](https://img.shields.io/npm/v/sealbound)](https://www.npmjs.com/package/sealbound) [![Downloads](https://img.shields.io/npm/dm/sealbound)](https://www.npmjs.com/package/sealbound) [![CI](https://github.com/fiscalbase/sealbound/actions/workflows/ci.yml/badge.svg)](https://github.com/fiscalbase/sealbound/actions/workflows/ci.yml) [![License](https://img.shields.io/npm/l/sealbound)](https://github.com/fiscalbase/sealbound/blob/main/LICENSE)

[Seal and open](#use) · [Rotate keys](#rotate-keys-and-upgrade-from-v1) · [Threat model](#what-it-protects-and-what-it-doesnt) · [Wire format](#the-format)

## Install

```bash
npm install sealbound
```

Or `pnpm add sealbound`, `yarn add sealbound`, `bun add sealbound`.

It is an ES module, and `require("sealbound")` loads it on Node.js 22.12 or later.

## Try the round trip

The example runs in one process. In a deployed app, generate the keys once and give each service only the key it needs.

```javascript
import { createOpener, createSealer, generateKeys } from "sealbound";

const { publicKey, secretKey } = generateKeys();
const context = ["user", "42", "api-token"];
const bytes = new TextEncoder().encode("example token");
const stored = createSealer(publicKey).seal(bytes, context);
const opener = createOpener({ secretKey });
console.log(new TextDecoder().decode(opener.open(stored, context)));
// example token
```

Store both fields of `stored` (`ciphertext` and `keyId`). Reconstruct the context from the owner of the record you intend to read. Copying those bytes to a different owner's row must not change whose context you pass to `open`.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/fiscalbase/sealbound/main/.github/diagrams/who-holds-what-dark.svg">
  <img src="https://raw.githubusercontent.com/fiscalbase/sealbound/main/.github/diagrams/who-holds-what-light.svg" alt="The API holds the public key and seals a secret it can't read back. The database holds sealed values. The worker holds the secret key and opens them." width="100%">
</picture>

## What it protects, and what it doesn't

Choose this design when the service that collects a secret should be able to write it without reading it later. Decide separately how you authenticate writers and respond to an opener compromise.

- **Post-quantum secure by default since v2.** Reading your database—or compromising a process that holds only the public key—reveals nothing about stored values except their length, even against a future quantum computer ("harvest now, decrypt later"). Since v2, `generateKeys()` produces hybrid X-Wing (`ML-KEM-768` + `X25519`) keys sealed with RFC 9180 HPKE Base Mode (HKDF-SHA256 + ChaCha20Poly1305), protecting against quantum attacks while keeping classical X25519 security as a floor. Values sealed with v1 keys (classical X25519) remain readable and can be upgraded in place with `reseal`.
- **A value can't be moved to another context.** Someone who can write to the database can't make one owner's value open as another's. Two values sealed for the same context can be swapped, so give each its own.
- **An old value can be put back.** Someone who can write to the database can restore an earlier sealed value for the same context, such as a token you replaced, and it opens. If that matters, put a version or a date in the context.
- **The public key lets anyone seal.** Whoever has the public key can seal a value of their own for any context, and with write access to the database can replace a stored secret with one they know. Keep the public key on your servers. The context stops a value from being moved; it doesn't prove who stored it.
- **The secret key opens everything.** Sealed boxes have no forward secrecy: after a leak, rotate, reseal, and treat what was sealed before as exposed.
- **The context and the key id aren't hidden.** Don't put a secret in a context.
- **Secrets stay in memory until the engine frees it.** JavaScript has no way to wipe a key or an opened value.
- **JavaScript isn't constant-time.** The noble libraries aim for constant-time algorithms, but no JavaScript engine guarantees it. An attacker who can make your opener process many values of their choosing and time it precisely is outside what this protects against.

The primitives come from [noble-post-quantum](https://github.com/paulmillr/noble-post-quantum#security) (X-Wing / ML-KEM-768), [noble-curves](https://github.com/paulmillr/noble-curves#security) (X25519), [noble-ciphers](https://github.com/paulmillr/noble-ciphers#security) (ChaCha20-Poly1305 and legacy XSalsa20-Poly1305) and [noble-hashes](https://github.com/paulmillr/noble-hashes#security) (HKDF-SHA256, SHA-3 and BLAKE2b). `noble-curves`, `noble-ciphers` and `noble-hashes` have been audited by independent firms; `noble-post-quantum` has been self-audited and independently verified against NIST ACVP vectors, and hybrid X-Wing ensures classical security never falls below X25519. This library's own code has not been independently audited: that is the RFC 9180 HPKE Base Mode glue, the legacy libsodium sealed box, the layout below and the key handling. Both formats are checked against independent implementations (`@hpke/*` for v2 and `libsodium` for v1) in the tests, in both directions.

## Use

### Make a key pair

```typescript
import { generateKeys } from "sealbound";

const { publicKey, secretKey } = generateKeys();
```

Keep the pair across restarts. Both keys are prefixed base64url strings suitable for environment variables (including Cloudflare Workers secrets): `publicKey` starts with `sb2pk_` (1,216 raw bytes, 1,628 characters) and `secretKey` starts with `sb2sk_` (32-byte seed, 49 characters). Give the public key to the servers that store secrets and the secret key only to what must read them. Don't ship the public key to browsers or apps: see [what it protects](#what-it-protects-and-what-it-doesnt).

### Seal

#### `createSealer(publicKey: string): Sealer`

```typescript
const sealer = createSealer(publicKey);
const sealed = sealer.seal(bytes, ["user", "42", "api-token"]);
// { ciphertext: Uint8Array, keyId: "v2_9f2c41d07a3be865" }
```

Passing a v2 secret key (`sb2sk_…`) to `createSealer` is refused with `"invalid_key"`. Legacy v1 public keys (32 bytes of standard base64) are also accepted and continue to seal v1 boxes.

Store both fields. `seal` takes a `Uint8Array`; use `new TextEncoder().encode(text)` for a string.

The second argument binds the bytes to a record. This **context** is not stored with the value and need not be secret. Supply exactly the same context when opening it.

- Give it as a list of parts: the kind of owner, the owner's id and, when one row holds several secrets, which one it is. Parts are kept apart, so `["org", "a:b", "c"]` and `["org", "a", "b:c"]` are two contexts. A single string works too, and is the same as a list of one part.
- When an owner can have several values of one kind, such as two API tokens, add a part that tells them apart, like the token's own id: `["user", "42", "api-token", tokenId]`. Two values sealed for the same context can be swapped for each other.
- Every part is a non-empty string: convert ids with `String(id)`. A missing id is refused instead of quietly becoming the text `"undefined"`.
- Contexts are compared byte for byte. `"é"` written as one character and as `e` plus an accent are two contexts, so build them from ids, not from text people type.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/fiscalbase/sealbound/main/.github/diagrams/bound-to-its-owner-dark.svg">
  <img src="https://raw.githubusercontent.com/fiscalbase/sealbound/main/.github/diagrams/bound-to-its-owner-light.svg" alt="A value sealed for user 42 opens with user 42's context. The same bytes copied onto user 7's row are refused with wrong_context." width="100%">
</picture>

### Open

#### `createOpener({ secretKey, retiredSecretKeys? }): Opener`

```typescript
const opener = createOpener({ secretKey });
const bytes = opener.open(sealed, ["user", "42", "api-token"]);
```

`opener.publicKey` is the public key that goes with the secret key, for the sealers. Both `secretKey` and `retiredSecretKeys` accept v2 keys (`sb2sk_…`) and legacy v1 keys (32 bytes of standard base64).

`open` throws a `SealboundError` when the value can't be opened, with the reason in `reason`.

| `reason` | What happened |
| --- | --- |
| `"wrong_context"` | The value was sealed for another context: it belongs to something else. |
| `"corrupt"` | The ciphertext was altered or damaged. |
| `"unknown_key"` | It was sealed with a key this opener doesn't hold. |
| `"unsupported_version"` | It has a layout this version of the library doesn't read. |
| `"malformed"` | What was passed isn't a sealed value: for example, the ciphertext came back from the database as a string, it is shorter than anything this library seals, or the text wasn't written by `encode`. |

Every function checks what it is given and throws one too.

| `reason` | What happened |
| --- | --- |
| `"invalid_value"` | The value to seal isn't a `Uint8Array`. |
| `"invalid_context"` | The context is empty, has an empty part, isn't made of strings, or has a broken character (a lone surrogate). |
| `"invalid_key"` | A key isn't a valid canonical v2 (`sb2pk_…` / `sb2sk_…`) or legacy v1 base64 key, or is a public key nothing can be sealed to. |
| `"key_mismatch"` | `reseal` was given a sealer that doesn't seal with the opener's current key. |

### Store it as text

#### `encode(sealed): string` and `decode(text): Sealed`

For a text column, `encode` writes a sealed value as one string and `decode` reads it back.

```typescript
encode(sealed); // "sb2.v2_9f2c41d07a3be865.gmSFSS_v…"
```

Legacy v1 values encode with the `sb1.` prefix (`sb1.<keyId>.<base64url>`), and `decode` reads both `sb2.` and `sb1.`.

### Rotate keys (and upgrade from v1)

#### `reseal({ opener, sealer }, sealed, context): Sealed | null`

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/fiscalbase/sealbound/main/.github/diagrams/key-rotation-dark.svg">
  <img src="https://raw.githubusercontent.com/fiscalbase/sealbound/main/.github/diagrams/key-rotation-light.svg" alt="Step 1: the opener holds the old key and the new one. Step 2: reseal moves each value onto the new key. Step 3: the old key is dropped." width="100%">
</picture>

Rotating between v2 keys and upgrading stored v1 values onto a v2 post-quantum key use the same four steps:

1. Make a new key pair with `generateKeys()`. Give the openers the new secret key, with the old one (v2 or legacy v1) as retired: `createOpener({ secretKey: newSecret, retiredSecretKeys: [oldSecret] })`. Old and new values both open.
2. Give the sealers the new public key (`sb2pk_…`).
3. Run `reseal` over every stored value and save what it returns. It returns `null` for a value already on the current key, and it opens each value it moved with the current key before returning it, so a rotation can't look finished while values stay behind: a sealer that isn't on the opener's current key is refused.
4. When no stored value has the old `keyId`, drop the old key from the retired list.

Use a sealer from `createSealer`. `reseal` hands the sealer each opened value, so a sealer of your own sees every secret; `reseal` checks what it returns, not what it does with what it was given.

```typescript
const sealer = createSealer(opener.publicKey);
for (const row of await db.select().from(tokens)) {
  const moved = reseal({ opener, sealer }, row, [
    "user",
    String(row.userId),
    "api-token",
  ]);
  if (moved) {
    await db.update(tokens).set(moved).where(eq(tokens.id, row.id));
  }
}
```

## The format

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/fiscalbase/sealbound/main/.github/diagrams/inside-a-sealed-value-dark.svg">
  <img src="https://raw.githubusercontent.com/fiscalbase/sealbound/main/.github/diagrams/inside-a-sealed-value-light.svg" alt="The ciphertext is an HPKE X-Wing sealed box: a 1,120-byte encapsulated key, the ChaCha20-Poly1305 encrypted part (holding a 0x02 version byte, the 32-byte hash of the context and the secret), and a 16-byte tag." width="100%">
</picture>

### v2 (post-quantum hybrid, default)

A v2 `ciphertext` is `enc || ct` from single-shot **RFC 9180 HPKE Base Mode** (`mode = 0x00`) with:

- **KEM:** X-Wing (`MLKEM768-X25519`, IANA `0x647a`, `draft-connolly-cfrg-xwing-kem` / `draft-ietf-hpke-pq`), `Nsk = 32`, `Npk = 1216`, `Nenc = 1120`
- **KDF:** HKDF-SHA256 (`0x0001`)
- **AEAD:** ChaCha20Poly1305 (`0x0003`)
- **`info`:** ASCII bytes `sealbound/v2`
- **`aad`:** empty (0 bytes)

The AEAD plaintext is:

| Bytes    | Content                            |
| -------- | ---------------------------------- |
| 1        | `0x02`, the version of this layout |
| 32       | the context's digest               |
| the rest | the value                          |

The context's digest is BLAKE2b-256 of the ASCII bytes `sealbound/v2` followed, for each part, by the length of the part's UTF-8 bytes as a 32-bit big-endian integer and those bytes. A context has at least one part, and every part is a non-empty string of valid Unicode. One string is a context of that one part.

`keyId` is `v2_` followed by BLAKE2b of the 1,216-byte public key with an 8-byte digest, in lowercase hex (`v2_<16 hex>`). Keys are encoded as `sb2pk_<unpadded base64url>` (public key, 1,216 bytes) and `sb2sk_<unpadded base64url>` (secret seed, 32 bytes).

As text, a v2 sealed value is `sb2.<keyId>.<ciphertext in base64url without padding>`. Only that exact canonical text is read back: padding, capitals in the key id, mismatched prefixes, or spare bits set in the last character are refused.

To implement a compatible v2 reader with any RFC 9180 HPKE library supporting X-Wing:

1. Check `ciphertext.length >= 1169`. Split `enc = ciphertext[0..1120)` and `ct = ciphertext[1120..)`.
2. Open with HPKE Base Mode (`0x647a`, `0x0001`, `0x0003`), `info = "sealbound/v2"`, empty `aad`.
3. Refuse what it returns if it is shorter than 33 bytes, or if its first byte isn't `0x02`.
4. Compute the v2 context digest you expect and compare it with bytes 1 to 32, in constant time. Refuse it if they differ.
5. The rest is the value.

### v1 (legacy libsodium, read and resealed)

A legacy v1 `ciphertext` is a libsodium sealed box (`crypto_box_seal`, at least 81 bytes) of `0x01 || BLAKE2b-256("sealbound/v1" || len+parts) || value`. Its `keyId` is 8-byte BLAKE2b of the 32-byte X25519 public key in lowercase hex (`<16 hex>`), its keys are 32 bytes of standard base64, and its text form is `sb1.<keyId>.<ciphertext in base64url without padding>`.

Values sealed by any released 1.x or 2.x version keep opening in every later version, with one historical exception: 1.0.0 derived the v1 box key wrongly on big-endian machines, so a value 1.0.0 sealed on one opens only with 1.0.0. Frozen test vectors sealed by `@hpke/*` (v2) and `libsodium` (v1) ensure neither format can drift without notice.

## Contributing

```bash
pnpm install
pnpm build        # builds dist/
pnpm check        # format, lint and unused code
pnpm check-types  # types
pnpm test         # tests
pnpm check-package # publint and attw
```

Every change reaches `main` through a pull request. The repository's rules are in [AGENTS.md](https://github.com/fiscalbase/sealbound/blob/main/AGENTS.md), and [SECURITY.md](https://github.com/fiscalbase/sealbound/blob/main/SECURITY.md) says how to report a vulnerability.

## License

[Apache 2.0](https://github.com/fiscalbase/sealbound/blob/main/LICENSE).
