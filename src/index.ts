import { equalBytes, isBytes as isNobleBytes } from "@noble/ciphers/utils.js";
import { blake2b } from "@noble/hashes/blake2.js";
import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";
import {
  checkX25519PublicKey,
  openV1,
  pairFromV1Secret,
  sealV1,
  V1_KEY_BYTES,
} from "./v1.ts";
import type { KeyPairV1 } from "./v1.ts";
import {
  generateV2KeyPair,
  openV2,
  pairFromV2Secret,
  prepareV2PublicKey,
  sealV2,
  V2_ENC_BYTES,
  V2_PUBLIC_KEY_BYTES,
  V2_SECRET_KEY_BYTES,
} from "./v2.ts";
import type { KeyPairV2, PreparedPublicKeyV2 } from "./v2.ts";

/** Why a key or an argument was refused, or a sealed value didn't open. */
export type SealboundErrorReason =
  | "invalid_key"
  | "key_mismatch"
  | "invalid_value"
  | "invalid_context"
  | "malformed"
  | "unknown_key"
  | "corrupt"
  | "unsupported_version"
  | "wrong_context";

export class SealboundError extends Error {
  readonly reason: SealboundErrorReason;

  constructor(
    message: string,
    reason: SealboundErrorReason,
    options?: ErrorOptions
  ) {
    super(message, options);
    this.name = "SealboundError";
    this.reason = reason;
  }
}

/** A sealed value, as it is stored: the box and the key that sealed it. */
export interface Sealed {
  /** An HPKE X-Wing sealed box (v2), or a legacy libsodium sealed box (v1). */
  ciphertext: Uint8Array;
  /** Identifies the key pair and box version that sealed it, so keys can be rotated. */
  keyId: string;
}

/**
 * What a value belongs to: one string, or the parts of a name
 * (`["user", id, "api-token"]`). Parts are kept apart when they are hashed,
 * so `["a:b", "c"]` and `["a", "b:c"]` are two contexts.
 */
export type Context = string | readonly string[];

type FormatVersion = 1 | 2;

type KeyPair = KeyPairV1 | KeyPairV2;

const BASE64 =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u;

const BASE64_URL = /^[A-Za-z0-9_-]*$/u;
const V1_KEY_ID = /^[0-9a-f]{16}$/u;
const V2_KEY_ID = /^v2_[0-9a-f]{16}$/u;

const V2_PUBLIC_KEY_PREFIX = "sb2pk_";
const V2_SECRET_KEY_PREFIX = "sb2sk_";
const V2_KEY_ID_PREFIX = "v2_";

const V1_KEY_BASE64_CHARS = Math.ceil(V1_KEY_BYTES / 3) * 4;
const V2_PUBLIC_KEY_CHARS = Math.ceil((V2_PUBLIC_KEY_BYTES * 4) / 3);
const V2_SECRET_KEY_CHARS = Math.ceil((V2_SECRET_KEY_BYTES * 4) / 3);

const KEY_ID_BYTES = 8;
const CONTEXT_BYTES = 32;
const TAG_BYTES = 16;

const TEXT_ENCODER = new TextEncoder();
const DOMAIN_V1 = TEXT_ENCODER.encode("sealbound/v1");
const DOMAIN_V2 = TEXT_ENCODER.encode("sealbound/v2");
const MAX_PART_BYTES = 0xff_ff_ff_ff;

/**
 * The shortest boxes this library seals, around a value of no bytes:
 * - v1: 32-byte ephemeral key + 16-byte tag + 1-byte version + 32-byte digest = 81
 * - v2: 1120-byte X-Wing encapsulation + 16-byte tag + 1-byte version + 32-byte digest = 1169
 */
const MIN_CIPHERTEXT_BYTES_V1 = V1_KEY_BYTES + TAG_BYTES + 1 + CONTEXT_BYTES;
const MIN_CIPHERTEXT_BYTES_V2 = V2_ENC_BYTES + TAG_BYTES + 1 + CONTEXT_BYTES;

/**
 * The checks of what a caller passes. Each takes what the types promise and
 * answers whether the promise was kept: a caller without types can pass
 * anything, and a string where bytes go would be sealed as zeros, or
 * `undefined` as a context would bind to nothing.
 */
const isText = (value: string): value is string => typeof value === "string";

const isOnePart = (value: Context): value is string =>
  typeof value === "string";

const isList = (value: readonly string[]): value is readonly string[] =>
  Array.isArray(value);

// noble's own test, so nothing passes here that the primitives then refuse:
// a real view over a buffer, of this realm or another. Bytes made in an
// iframe or a test sandbox are no instance of this realm's Uint8Array, and
// are bytes all the same; an object that only names itself one is not.
const isBytes = (value: Uint8Array): value is Uint8Array => isNobleBytes(value);

const isRecord = (value: Sealed): value is Sealed =>
  typeof value === "object" && value !== null;

const isObject = <T extends object>(value: T): value is T =>
  typeof value === "object" && value !== null;

const isFunction = <T extends Opener["open"] | Sealer["seal"]>(
  value: T
): value is T => typeof value === "function";

interface OpenerKeys {
  secretKey: string;
  retiredSecretKeys?: readonly string[];
}

interface Tools {
  opener: Opener;
  sealer: Sealer;
}

const fromBase64 = (value: string) =>
  Uint8Array.from(atob(value), (character) => character.codePointAt(0) ?? 0);

/** How many bytes become characters at once: few enough to pass as arguments. */
const CHUNK = 0x80_00;

const toBase64 = (bytes: Uint8Array) => {
  let binary = "";

  for (let start = 0; start < bytes.length; start += CHUNK) {
    binary += String.fromCodePoint(...bytes.subarray(start, start + CHUNK));
  }

  return btoa(binary);
};

const toBase64Url = (bytes: Uint8Array) =>
  toBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

const fromBase64Url = (value: string) => {
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/");

  return fromBase64(base64.padEnd(Math.ceil(base64.length / 4) * 4, "="));
};

const hash = (bytes: Uint8Array, length: number) =>
  blake2b(bytes, { dkLen: length });

const invalidKey = (message: string, cause?: unknown) =>
  new SealboundError(
    message,
    "invalid_key",
    cause === undefined ? undefined : { cause }
  );

/**
 * A legacy v1 key from its text: standard base64 of exactly 32 bytes, in the
 * one spelling base64 has for them. Its last character has bits to spare,
 * which a decoder ignores, so other texts would read as the same key.
 */
const v1KeyFrom = (value: string) => {
  if (
    !isText(value) ||
    value.length !== V1_KEY_BASE64_CHARS ||
    !BASE64.test(value)
  ) {
    throw invalidKey("The key is not a valid sealbound key");
  }

  const bytes = fromBase64(value);

  if (bytes.length !== V1_KEY_BYTES || toBase64(bytes) !== value) {
    throw invalidKey("The key is not a valid sealbound key");
  }

  return bytes;
};

/**
 * A v2 key from its prefixed unpadded base64url text, in the one canonical
 * spelling base64url has for those bytes.
 */
const v2KeyFrom = (
  value: string,
  prefix: string,
  expectedBytes: number,
  expectedChars: number
) => {
  const body = value.slice(prefix.length);

  if (body.length !== expectedChars || !BASE64_URL.test(body)) {
    throw invalidKey("The key is not a valid sealbound key");
  }

  const bytes = fromBase64Url(body);

  if (bytes.length !== expectedBytes || toBase64Url(bytes) !== body) {
    throw invalidKey("The key is not a valid sealbound key");
  }

  return bytes;
};

type ParsedPublicKey =
  | { bytes: Uint8Array; version: 1 }
  | { prepared: PreparedPublicKeyV2; version: 2 };

const publicKeyFrom = (value: string): ParsedPublicKey => {
  if (!isText(value)) {
    throw invalidKey("The public key is not a valid sealbound key");
  }

  if (value.startsWith(V2_PUBLIC_KEY_PREFIX)) {
    const bytes = v2KeyFrom(
      value,
      V2_PUBLIC_KEY_PREFIX,
      V2_PUBLIC_KEY_BYTES,
      V2_PUBLIC_KEY_CHARS
    );

    try {
      return { prepared: prepareV2PublicKey(bytes), version: 2 };
    } catch (error) {
      throw invalidKey("The public key is not usable", error);
    }
  }

  const bytes = v1KeyFrom(value);

  try {
    checkX25519PublicKey(bytes);
  } catch (error) {
    throw invalidKey("The public key is not usable", error);
  }

  return { bytes, version: 1 };
};

/**
 * A key pair's id: BLAKE2b of its public key with an 8-byte digest, in hex,
 * prefixed with `v2_` for v2 keys so the id's form distinguishes v2 boxes from
 * legacy v1 boxes.
 */
const keyIdOf = (publicKey: Uint8Array, version: FormatVersion) => {
  const hex = bytesToHex(hash(publicKey, KEY_ID_BYTES));

  return version === 2 ? `${V2_KEY_ID_PREFIX}${hex}` : hex;
};

const formatPublicKey = (pair: KeyPair) =>
  pair.version === 2
    ? `${V2_PUBLIC_KEY_PREFIX}${toBase64Url(pair.publicKey)}`
    : toBase64(pair.publicKey);

const versionOfKeyId = (keyId: string): FormatVersion | null => {
  if (V2_KEY_ID.test(keyId)) {
    return 2;
  }

  if (V1_KEY_ID.test(keyId)) {
    return 1;
  }

  return null;
};

/**
 * A surrogate that is not half of a pair: with the `u` flag a pair is read
 * as one character, so only a lone one matches.
 */
const LONE_SURROGATE = /\p{Surrogate}/u;

const invalidContext = (message: string) =>
  new SealboundError(message, "invalid_context");

/**
 * A context's parts as bytes. A part is a string with something in it, whose
 * every character is a real one: a lone surrogate has no UTF-8 of its own
 * and would be written as U+FFFD, the same bytes as another lone surrogate.
 */
const partsOf = (context: Context) => {
  const parts = isOnePart(context) ? [context] : context;

  if (!isList(parts) || parts.length === 0) {
    throw invalidContext("A context is a string or a list of strings");
  }

  // Array.from visits a hole in the list as `undefined`, where map skips it.
  return Array.from(parts, (part) => {
    if (!isText(part) || part === "") {
      throw invalidContext("A context's part is an empty string or no string");
    }

    if (LONE_SURROGATE.test(part)) {
      throw invalidContext("A context's part has a lone surrogate");
    }

    return TEXT_ENCODER.encode(part);
  });
};

/**
 * Copies a valid context so a custom sealer cannot mutate the caller's list or
 * what `reseal` later checks. Rejects non-string / non-array values (including
 * other iterables like `Set`) with `invalid_context`.
 */
const copyContext = (context: Context): Context => {
  if (isOnePart(context)) {
    partsOf(context);

    return context;
  }

  if (!isList(context)) {
    throw invalidContext("A context is a string or a list of strings");
  }

  const copy = [...context];
  partsOf(copy);

  return copy;
};

/**
 * BLAKE2b-256 of the version's domain and then each part behind its length, as
 * four big-endian bytes: no two lists of parts are hashed as the same bytes.
 */
const digestOfParts = (
  parts: readonly Uint8Array[],
  version: FormatVersion
) => {
  const domain = version === 2 ? DOMAIN_V2 : DOMAIN_V1;
  let size = domain.length;

  for (const part of parts) {
    if (part.length > MAX_PART_BYTES) {
      throw invalidContext("A context's part is too long");
    }

    size += 4 + part.length;
  }

  // Written into one buffer: a context may have more parts than a function
  // takes arguments.
  const bytes = new Uint8Array(size);
  const view = new DataView(bytes.buffer);
  bytes.set(domain);
  let offset = domain.length;

  for (const part of parts) {
    view.setUint32(offset, part.length);
    bytes.set(part, offset + 4);
    offset += 4 + part.length;
  }

  return hash(bytes, CONTEXT_BYTES);
};

/** What is sealed: the version, the context's digest and the value. */
const bind = (
  plaintext: Uint8Array,
  context: Context,
  version: FormatVersion
) => {
  const digest = digestOfParts(partsOf(context), version);

  // A string here would be written as zeros, one for each character.
  if (!isBytes(plaintext)) {
    throw new SealboundError(
      "The value to seal is not a Uint8Array",
      "invalid_value"
    );
  }

  return concatBytes(Uint8Array.of(version), digest, plaintext);
};

const unbind = (
  framed: Uint8Array,
  expected: Uint8Array,
  version: FormatVersion
) => {
  if (framed.length < 1 + CONTEXT_BYTES) {
    throw new SealboundError(
      "The sealed value holds less than this library seals",
      "malformed"
    );
  }

  if (framed[0] !== version) {
    throw new SealboundError(
      "The sealed value has a layout this version doesn't read",
      "unsupported_version"
    );
  }

  if (!equalBytes(framed.subarray(1, 1 + CONTEXT_BYTES), expected)) {
    throw new SealboundError(
      "The sealed value doesn't belong to this context",
      "wrong_context"
    );
  }

  return framed.slice(1 + CONTEXT_BYTES);
};

const notSealed = () =>
  new SealboundError(
    "A sealed value is a Uint8Array ciphertext and a valid key id",
    "malformed"
  );

interface CheckedSealed {
  sealed: Sealed;
  version: FormatVersion;
}

/** A stored value as it must be to be opened: its two fields, of their types. */
const checkSealed = (sealed: Sealed): CheckedSealed => {
  if (!isRecord(sealed)) {
    throw notSealed();
  }

  // Each field is read once and what was read is what is used: an object
  // whose fields are computed could answer differently the second time.
  const { ciphertext, keyId } = sealed;
  const version = isText(keyId) ? versionOfKeyId(keyId) : null;

  if (version === null) {
    throw notSealed();
  }

  const minBytes =
    version === 2 ? MIN_CIPHERTEXT_BYTES_V2 : MIN_CIPHERTEXT_BYTES_V1;

  if (!isBytes(ciphertext) || ciphertext.length < minBytes) {
    throw notSealed();
  }

  return { sealed: { ciphertext, keyId }, version };
};

/** Reads and validates `createOpener`'s options once so shifting getters can't bypass checks. */
const checkOpenerKeys = (keys: OpenerKeys) => {
  if (!isObject(keys)) {
    throw invalidKey(
      "An opener takes a secret key and a list of retired secret keys"
    );
  }

  const { retiredSecretKeys, secretKey } = keys;

  if (
    !isText(secretKey) ||
    (retiredSecretKeys !== undefined && !isList(retiredSecretKeys))
  ) {
    throw invalidKey(
      "An opener takes a secret key and a list of retired secret keys"
    );
  }

  return {
    retiredSecretKeys:
      retiredSecretKeys === undefined ? [] : [...retiredSecretKeys],
    secretKey,
  };
};

/** Reads and validates `reseal`'s tools once so shifting getters can't swap objects mid-call. */
const checkTools = (tools: Tools) => {
  if (!isObject(tools)) {
    throw new SealboundError(
      "reseal takes an opener and a sealer",
      "malformed"
    );
  }

  const { opener, sealer } = tools;

  if (!isObject(opener) || !isObject(sealer)) {
    throw new SealboundError(
      "reseal takes an opener and a sealer",
      "malformed"
    );
  }

  const { keyId: openerKeyId, open } = opener;
  const { keyId: sealerKeyId, seal } = sealer;

  if (
    !isFunction(open) ||
    !isFunction(seal) ||
    !isText(openerKeyId) ||
    !isText(sealerKeyId)
  ) {
    throw new SealboundError(
      "reseal takes an opener and a sealer",
      "malformed"
    );
  }

  return {
    open: (sealed: Sealed, context: Context) =>
      open.call(opener, sealed, context),
    openerKeyId,
    seal: (plaintext: Uint8Array, context: Context) =>
      seal.call(sealer, plaintext, context),
    sealerKeyId,
  };
};

/** A new post-quantum hybrid (X-Wing) key pair, prefixed and base64url-encoded. */
export const generateKeys = () => {
  const { publicKey, secretKey } = generateV2KeyPair();

  return {
    publicKey: `${V2_PUBLIC_KEY_PREFIX}${toBase64Url(publicKey)}`,
    secretKey: `${V2_SECRET_KEY_PREFIX}${toBase64Url(secretKey)}`,
  };
};

/** Seals with the public key, which is all it holds: it can't open anything. */
export interface Sealer {
  keyId: string;
  seal: (plaintext: Uint8Array, context: Context) => Sealed;
}

/** Opens sealed values; whoever holds one holds the secret keys. */
export interface Opener {
  /** The current key's id; values sealed with a retired key still open. */
  keyId: string;
  open: (sealed: Sealed, context: Context) => Uint8Array;
  /** The current key's public half, for the sealers. */
  publicKey: string;
}

/**
 * A sealer for `publicKey` (a v2 `sb2pk_…` key, or a legacy v1 base64 key).
 * `seal` binds the value to `context`, which names what it belongs to
 * (`["user", id, "api-token"]`): the context is sealed inside the box, and
 * opening with another one is refused. A value copied onto another owner's row
 * therefore fails to open instead of opening as that owner's.
 */
export const createSealer = (publicKey: string): Sealer => {
  const parsed = publicKeyFrom(publicKey);

  if (parsed.version === 2) {
    const keyId = keyIdOf(parsed.prepared.bytes, 2);

    return Object.freeze({
      keyId,
      seal: (plaintext: Uint8Array, context: Context) => ({
        ciphertext: sealV2(bind(plaintext, context, 2), parsed.prepared),
        keyId,
      }),
    });
  }

  const keyId = keyIdOf(parsed.bytes, 1);

  return Object.freeze({
    keyId,
    seal: (plaintext: Uint8Array, context: Context) => ({
      ciphertext: sealV1(bind(plaintext, context, 1), parsed.bytes),
      keyId,
    }),
  });
};

const pairOf = (secretKey: string): KeyPair => {
  if (!isText(secretKey)) {
    throw invalidKey("The secret key is not a valid sealbound key");
  }

  if (secretKey.startsWith(V2_SECRET_KEY_PREFIX)) {
    return pairFromV2Secret(
      v2KeyFrom(
        secretKey,
        V2_SECRET_KEY_PREFIX,
        V2_SECRET_KEY_BYTES,
        V2_SECRET_KEY_CHARS
      )
    );
  }

  return pairFromV1Secret(v1KeyFrom(secretKey));
};

/**
 * An opener holding `secretKey`, the current key, whose public half the
 * sealers use, and `retiredSecretKeys`, the earlier ones (v2 or legacy v1),
 * for as long as anything sealed with them remains.
 */
export const createOpener = (keys: OpenerKeys): Opener => {
  const { retiredSecretKeys, secretKey } = checkOpenerKeys(keys);
  const current = pairOf(secretKey);
  const keyId = keyIdOf(current.publicKey, current.version);
  const keyring = new Map<string, KeyPair>([[keyId, current]]);

  for (const retired of retiredSecretKeys) {
    const pair = pairOf(retired);
    keyring.set(keyIdOf(pair.publicKey, pair.version), pair);
  }

  const decrypt = ({ ciphertext, keyId: sealedWith }: Sealed) => {
    const pair = keyring.get(sealedWith);

    if (!pair) {
      throw new SealboundError(
        `Sealed with key ${sealedWith}, which this opener doesn't hold`,
        "unknown_key"
      );
    }

    try {
      return pair.version === 2
        ? openV2(ciphertext, pair)
        : openV1(ciphertext, pair);
    } catch (error) {
      throw new SealboundError(
        "The sealed value is corrupt or was altered",
        "corrupt",
        { cause: error }
      );
    }
  };

  return Object.freeze({
    keyId,
    open: (sealed: Sealed, context: Context) => {
      const parts = partsOf(context);
      const { sealed: checked, version } = checkSealed(sealed);
      const digest = digestOfParts(parts, version);

      return unbind(decrypt(checked), digest, version);
    },
    publicKey: formatPublicKey(current),
  });
};

const mismatch = (cause?: unknown) =>
  new SealboundError(
    "The sealer doesn't seal with the opener's current key",
    "key_mismatch",
    { cause }
  );

/**
 * The value to store in place of `sealed`, sealed with the current key and
 * bound to the same `context`, or null when it already is: the step of a key
 * rotation, run over every stored value. Moves legacy v1 values onto a v2 key
 * as well. The sealer is given the opened value, so it must be one you trust.
 * The sealer must seal with the opener's current key; with any other, a
 * rotation would look finished while values stayed on a key about to be
 * dropped, or move to one nobody can open.
 */
export const reseal = (
  tools: Tools,
  sealed: Sealed,
  context: Context
): Sealed | null => {
  const { open, openerKeyId, seal, sealerKeyId } = checkTools(tools);

  if (sealerKeyId !== openerKeyId) {
    throw mismatch();
  }

  // Everything is read once and kept: the stored value, the context and the
  // opened bytes. The sealer gets copies, so one that changes what it is
  // handed changes nothing that is checked afterwards.
  const { sealed: stored } = checkSealed(sealed);
  const bound = copyContext(context);
  const original = open(stored, bound);

  if (stored.keyId === openerKeyId) {
    return null;
  }

  // What the sealer made is opened, not believed: a sealer of the caller's
  // own may seal with another key, for another context or another value, and
  // say it didn't. The value is on the opener's current key only if that key
  // opens it to the same bytes.
  const { sealed: moved } = checkSealed(
    seal(new Uint8Array(original), isOnePart(bound) ? bound : [...bound])
  );

  if (moved.keyId !== openerKeyId) {
    throw mismatch();
  }

  let reopened: Uint8Array;

  try {
    reopened = open(moved, bound);
  } catch (error) {
    throw mismatch(error);
  }

  if (!equalBytes(reopened, original)) {
    throw mismatch();
  }

  return moved;
};

const PREFIX_V1 = "sb1";
const PREFIX_V2 = "sb2";

/**
 * A sealed value as one string, for a text column:
 * `sb2.<key id>.<ciphertext in base64url, unpadded>` (or `sb1.…` for a legacy
 * v1 value).
 */
export const encode = (sealed: Sealed) => {
  const {
    sealed: { ciphertext, keyId },
    version,
  } = checkSealed(sealed);

  const prefix = version === 2 ? PREFIX_V2 : PREFIX_V1;

  return `${prefix}.${keyId}.${toBase64Url(ciphertext)}`;
};

const versionOfPrefix = (prefix: string | undefined): FormatVersion | null => {
  if (prefix === PREFIX_V2) {
    return 2;
  }

  if (prefix === PREFIX_V1) {
    return 1;
  }

  return null;
};

/** The sealed value a string from `encode` holds. */
export const decode = (text: string): Sealed => {
  const [prefix, keyId, base64Url, ...rest] = isText(text)
    ? text.split(".")
    : [];

  const expectedVersion = versionOfPrefix(prefix);

  if (
    expectedVersion === null ||
    keyId === undefined ||
    versionOfKeyId(keyId) !== expectedVersion ||
    base64Url === undefined ||
    !BASE64_URL.test(base64Url) ||
    // Unpadded base64 never leaves one character over.
    base64Url.length % 4 === 1 ||
    rest.length > 0
  ) {
    throw new SealboundError(
      "The text is not a sealed value written by encode",
      "malformed"
    );
  }

  const sealed = {
    ciphertext: fromBase64Url(base64Url),
    keyId,
  };

  // Base64 ignores the bits its last character has to spare, so several
  // texts would read as the same value: only the one encode writes is taken.
  if (encode(sealed) !== text) {
    throw new SealboundError(
      "The text is not a sealed value written by encode",
      "malformed"
    );
  }

  return sealed;
};
