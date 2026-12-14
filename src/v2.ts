import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { expand, extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import { concatBytes } from "@noble/hashes/utils.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import type { KEMPrepared } from "@noble/post-quantum/ml-kem.js";
import { checkX25519PublicKey, V1_KEY_BYTES } from "./v1.ts";

const encoder = new TextEncoder();

/** X-Wing (IANA HPKE KEM 0x647a) sizes in bytes: Nsk = 32, Npk = 1216, Nenc = 1120. */
export const V2_SECRET_KEY_BYTES = 32;
export const V2_PUBLIC_KEY_BYTES = 1216;
export const V2_ENC_BYTES = 1120;

const V2_MLKEM_PUBLIC_KEY_BYTES = 1184;
const V2_MLKEM_CIPHERTEXT_BYTES = 1088;
const V2_MLKEM_SEED_BYTES = 64;
const V2_EXPANDED_SEED_BYTES = V2_MLKEM_SEED_BYTES + V1_KEY_BYTES;
const XWING_LABEL = encoder.encode("\\.//^\\");

/**
 * RFC 9180 HPKE Base Mode (0x00) with:
 * - KEM:  X-Wing / MLKEM768-X25519 (IANA 0x647a)
 * - KDF:  HKDF-SHA256 (0x0001)
 * - AEAD: ChaCha20Poly1305 (0x0003)
 */
const HPKE_VERSION = encoder.encode("HPKE-v1");

const HPKE_SUITE_ID = concatBytes(
  encoder.encode("HPKE"),
  Uint8Array.of(0x64, 0x7a, 0x00, 0x01, 0x00, 0x03)
);

const HPKE_MODE_BASE = Uint8Array.of(0x00);
const HPKE_INFO = encoder.encode("sealbound/v2");
const EMPTY = new Uint8Array(0);
const LABEL_PSK_ID_HASH = encoder.encode("psk_id_hash");
const LABEL_INFO_HASH = encoder.encode("info_hash");
const LABEL_SECRET = encoder.encode("secret");
const LABEL_KEY = encoder.encode("key");
const LABEL_BASE_NONCE = encoder.encode("base_nonce");
const AEAD_KEY_BYTES = 32;
const AEAD_NONCE_BYTES = 12;

const i2osp2 = (value: number) => {
  const bytes = new Uint8Array(2);
  new DataView(bytes.buffer).setUint16(0, value);

  return bytes;
};

const labeledExtract = (salt: Uint8Array, label: Uint8Array, ikm: Uint8Array) =>
  extract(sha256, concatBytes(HPKE_VERSION, HPKE_SUITE_ID, label, ikm), salt);

const labeledExpand = (
  prk: Uint8Array,
  label: Uint8Array,
  info: Uint8Array,
  length: number
) =>
  expand(
    sha256,
    prk,
    concatBytes(i2osp2(length), HPKE_VERSION, HPKE_SUITE_ID, label, info),
    length
  );

/** Constant across every v2 box: Base mode, empty PSK id, info = "sealbound/v2". */
const KEY_SCHEDULE_CONTEXT = concatBytes(
  HPKE_MODE_BASE,
  labeledExtract(EMPTY, LABEL_PSK_ID_HASH, EMPTY),
  labeledExtract(EMPTY, LABEL_INFO_HASH, HPKE_INFO)
);

const keyScheduleBase = (sharedSecret: Uint8Array) => {
  const secret = labeledExtract(sharedSecret, LABEL_SECRET, EMPTY);

  return {
    key: labeledExpand(secret, LABEL_KEY, KEY_SCHEDULE_CONTEXT, AEAD_KEY_BYTES),
    nonce: labeledExpand(
      secret,
      LABEL_BASE_NONCE,
      KEY_SCHEDULE_CONTEXT,
      AEAD_NONCE_BYTES
    ),
  };
};

const xwingCombine = (
  ssM: Uint8Array,
  ssX: Uint8Array,
  ctX: Uint8Array,
  pkX: Uint8Array
) => sha3_256(concatBytes(ssM, ssX, ctX, pkX, XWING_LABEL));

const x25519Shared = (secretKey: Uint8Array, publicKey: Uint8Array) => {
  const shared = new Uint8Array(x25519.getSharedSecret(secretKey, publicKey));

  // noble refuses points of low order whose shared secret is all zeros.
  // Checked here too so the classical floor never rests on that alone.
  if (shared.every((byte) => byte === 0)) {
    throw new Error("The two X25519 keys share no secret");
  }

  return shared;
};

export interface PreparedPublicKeyV2 {
  bytes: Uint8Array;
  mlkem: KEMPrepared;
  x25519PublicKey: Uint8Array;
}

/**
 * Validates and prepares an X-Wing public key (ML-KEM-768 encapsulation key ||
 * X25519 key) with zero CSPRNG calls, pre-expanding the public ML-KEM matrix
 * once per sealer instead of per seal.
 */
export const prepareV2PublicKey = (
  publicKey: Uint8Array
): PreparedPublicKeyV2 => {
  const x25519PublicKey = publicKey.subarray(V2_MLKEM_PUBLIC_KEY_BYTES);
  checkX25519PublicKey(x25519PublicKey);

  const mlkem = ml_kem768.prepare(
    publicKey.subarray(0, V2_MLKEM_PUBLIC_KEY_BYTES)
  );

  return { bytes: publicKey, mlkem, x25519PublicKey };
};

export const generateV2KeyPair = () => ml_kem768_x25519.keygen();

export interface KeyPairV2 {
  mlkem: KEMPrepared;
  mlkemSecretKey: Uint8Array;
  publicKey: Uint8Array;
  version: 2;
  x25519PublicKey: Uint8Array;
  x25519SecretKey: Uint8Array;
}

/**
 * Expands a 32-byte X-Wing seed once (draft-connolly-cfrg-xwing-kem, §5.2)
 * and prepares its public ML-KEM matrix, avoiding repeated ML-KEM + X25519
 * keygens on every open.
 */
export const pairFromV2Secret = (secretSeed: Uint8Array): KeyPairV2 => {
  const expanded = shake256(secretSeed, { dkLen: V2_EXPANDED_SEED_BYTES });
  const mlkemPair = ml_kem768.keygen(expanded.subarray(0, V2_MLKEM_SEED_BYTES));
  const x25519SecretKey = expanded.slice(V2_MLKEM_SEED_BYTES);
  const x25519PublicKey = x25519.getPublicKey(x25519SecretKey);
  const publicKey = concatBytes(mlkemPair.publicKey, x25519PublicKey);
  const mlkem = ml_kem768.prepare(mlkemPair.publicKey);

  return {
    mlkem,
    mlkemSecretKey: mlkemPair.secretKey,
    publicKey,
    version: 2,
    x25519PublicKey,
    x25519SecretKey,
  };
};

/** Single-shot HPKE Base Mode Seal: the 1120-byte X-Wing encapsulation, then the AEAD ciphertext. */
export const sealV2 = (message: Uint8Array, recipient: PreparedPublicKeyV2) => {
  const { cipherText: ctM, sharedSecret: ssM } = recipient.mlkem.encapsulate();
  const ephemeral = x25519.keygen();
  const ssX = x25519Shared(ephemeral.secretKey, recipient.x25519PublicKey);

  const sharedSecret = xwingCombine(
    ssM,
    ssX,
    ephemeral.publicKey,
    recipient.x25519PublicKey
  );

  const { key, nonce } = keyScheduleBase(sharedSecret);
  const ct = chacha20poly1305(key, nonce).encrypt(message);

  return concatBytes(ctM, ephemeral.publicKey, ct);
};

/** Single-shot HPKE Base Mode Open; throws when the box is not authentic. */
export const openV2 = (sealed: Uint8Array, keys: KeyPairV2) => {
  const ctM = sealed.subarray(0, V2_MLKEM_CIPHERTEXT_BYTES);
  const ctX = sealed.subarray(V2_MLKEM_CIPHERTEXT_BYTES, V2_ENC_BYTES);
  const ssM = keys.mlkem.decapsulate(ctM, keys.mlkemSecretKey);
  const ssX = x25519Shared(keys.x25519SecretKey, ctX);
  const sharedSecret = xwingCombine(ssM, ssX, ctX, keys.x25519PublicKey);
  const { key, nonce } = keyScheduleBase(sharedSecret);

  return chacha20poly1305(key, nonce).decrypt(sealed.subarray(V2_ENC_BYTES));
};
