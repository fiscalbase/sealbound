import { hsalsa, secretbox } from "@noble/ciphers/salsa.js";
import { u8, u32 } from "@noble/ciphers/utils.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { blake2b } from "@noble/hashes/blake2.js";
import { concatBytes } from "@noble/hashes/utils.js";

export const V1_KEY_BYTES = 32;
const V1_NONCE_BYTES = 24;

/**
 * The Salsa20 constant, as words read from its bytes: noble swaps the words
 * it is given on a big-endian machine, so words written as numbers would be
 * swapped into another constant there.
 */
const SIGMA = u32(new TextEncoder().encode("expand 32-byte k"));

/**
 * X25519 ignores a public key's top bit and reads the rest modulo the field's
 * prime 2^255 - 19 (RFC 7748, section 5): 0xed, thirty 0xff and 0x7f as
 * little-endian bytes. Anything at or above the prime is another spelling of a
 * smaller key and would get another id.
 */
const isCanonicalX25519 = (key: Uint8Array) => {
  const [first = 0, ...rest] = key;
  const last = rest.pop() ?? 0;

  return (
    last < 0x7f ||
    (last === 0x7f && (first < 0xed || rest.some((byte) => byte !== 0xff)))
  );
};

/**
 * A fixed scalar for checking that a public key is not a low-order point:
 * X25519 clamps it into [2^254, 2^255), which is never a multiple of the prime
 * subgroup order, so any non-low-order point yields a non-zero shared secret
 * without calling the CSPRNG during key validation.
 */
const CHECK_SCALAR = new Uint8Array(V1_KEY_BYTES).fill(1);

/**
 * Checks that an X25519 public key is canonical and not a point of low order,
 * which shares an all-zero secret with any key (RFC 7748, section 6.1).
 */
export const checkX25519PublicKey = (key: Uint8Array) => {
  if (!isCanonicalX25519(key)) {
    throw new Error("The X25519 public key is not canonical");
  }

  const shared = new Uint8Array(x25519.getSharedSecret(CHECK_SCALAR, key));

  if (shared.every((byte) => byte === 0)) {
    throw new Error("The X25519 public key has low order");
  }
};

/**
 * NaCl's `crypto_box_beforenm`: the box key two X25519 keys share, which
 * HSalsa20 turns from the raw shared secret.
 */
const boxKey = (secretKey: Uint8Array, publicKey: Uint8Array) => {
  const shared = new Uint8Array(x25519.getSharedSecret(secretKey, publicKey));

  // noble refuses the points of low order, whose shared secret is all zeros
  // whatever the secret key. Checked here too, so that doesn't rest on it.
  if (shared.every((byte) => byte === 0)) {
    throw new Error("The two keys share no secret");
  }

  const key = new Uint32Array(V1_KEY_BYTES / 4);
  hsalsa(SIGMA, u32(shared), new Uint32Array(4), key);

  return u8(key);
};

/** A sealed box's nonce, which both sides derive from the two public keys. */
const sealNonce = (ephemeral: Uint8Array, recipient: Uint8Array) =>
  blake2b(concatBytes(ephemeral, recipient), { dkLen: V1_NONCE_BYTES });

/** libsodium's `crypto_box_seal`: the ephemeral public key, then the box. */
export const sealV1 = (message: Uint8Array, recipient: Uint8Array) => {
  const ephemeral = x25519.keygen();

  const box = secretbox(
    boxKey(ephemeral.secretKey, recipient),
    sealNonce(ephemeral.publicKey, recipient)
  ).seal(message);

  return concatBytes(ephemeral.publicKey, box);
};

export interface KeyPairV1 {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  version: 1;
}

export const pairFromV1Secret = (secretKey: Uint8Array): KeyPairV1 => ({
  publicKey: x25519.getPublicKey(secretKey),
  secretKey,
  version: 1,
});

/** libsodium's `crypto_box_seal_open`; throws when the box is not authentic. */
export const openV1 = (sealed: Uint8Array, keys: KeyPairV1) => {
  const ephemeral = sealed.subarray(0, V1_KEY_BYTES);

  return secretbox(
    boxKey(keys.secretKey, ephemeral),
    sealNonce(ephemeral, keys.publicKey)
  ).open(sealed.subarray(V1_KEY_BYTES));
};
