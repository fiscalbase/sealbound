import type { webcrypto } from "node:crypto";
import vm from "node:vm";
import * as hegel from "@hegeldev/hegel";
import * as gs from "@hegeldev/hegel/generators";
import { Chacha20Poly1305 } from "@hpke/chacha20poly1305";
import { CipherSuite, HkdfSha256 } from "@hpke/core";
import { XWing } from "@hpke/hybridkem-x-wing";
import sodium, { ready, to_hex } from "libsodium-wrappers";
import { describe, expect, it } from "vitest";
import {
  createOpener,
  createSealer,
  decode,
  encode,
  generateKeys,
  reseal,
  SealboundError,
} from "../src/index.ts";
import type { Context, Sealed } from "../src/index.ts";

declare global {
  type CryptoKey = webcrypto.CryptoKey;

  type CryptoKeyPair = webcrypto.CryptoKeyPair;
}

await ready;

const hpkeSuite = new CipherSuite({
  aead: new Chacha20Poly1305(),
  kdf: new HkdfSha256(),
  kem: new XWing(),
});

const keys = generateKeys();
const other = generateKeys();
const sealer = createSealer(keys.publicKey);
const opener = createOpener({ secretKey: keys.secretKey });
const CONTEXT = ["user", "a", "api-token"];
const encoder = new TextEncoder();
const HPKE_INFO = encoder.encode("sealbound/v2");

const generateV1Keys = () => {
  const pair = sodium.crypto_box_keypair();

  return {
    publicKey: Buffer.from(pair.publicKey).toString("base64"),
    secretKey: Buffer.from(pair.privateKey).toString("base64"),
  };
};

const v1Keys = generateV1Keys();
const v1Sealer = createSealer(v1Keys.publicKey);
const v1Opener = createOpener({ secretKey: v1Keys.secretKey });

/** The reason a call is refused for, or null when it isn't. */
const refusal = (call: () => object | string) => {
  try {
    call();
  } catch (error) {
    if (error instanceof SealboundError) {
      return error.reason;
    }

    throw error;
  }

  return null;
};

/**
 * These let a test pass any value where the types ask for another, as a
 * caller without types does: each claims the value is what the library takes,
 * and checks nothing, which is the library's to do.
 */
const asContext = (_value: unknown): _value is Context => true;
const asBytes = (_value: unknown): _value is Uint8Array => true;
const asSealed = (_value: unknown): _value is Sealed => true;
const asText = (_value: unknown): _value is string => true;

const asKeys = (
  _value: unknown
): _value is Parameters<typeof createOpener>[0] => true;

const asTools = (_value: unknown): _value is Parameters<typeof reseal>[0] =>
  true;

const drawParts = (tc: hegel.TestCase) =>
  Array.from(
    { length: tc.draw(gs.integers({ maxValue: 4, minValue: 1 })) },
    () => tc.draw(gs.text({ maxSize: 20, minSize: 1 }))
  );

/**
 * The inner layout, computed independently with libsodium's BLAKE2b: the
 * version byte, the digest of a context and the plaintext.
 */
const partBytes = (part: string) => {
  const bytes = encoder.encode(part);
  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, bytes.length);

  return [...length, ...bytes];
};

const digestOf = (context: Context, domain: "sealbound/v1" | "sealbound/v2") =>
  sodium.crypto_generichash(
    32,
    Uint8Array.from([
      ...encoder.encode(domain),
      ...[context].flat().flatMap(partBytes),
    ]),
    null
  );

const framedV1 = (plaintext: Uint8Array, context: Context, version = 1) =>
  Uint8Array.from([
    version,
    ...digestOf(context, "sealbound/v1"),
    ...plaintext,
  ]);

const framedV2 = (plaintext: Uint8Array, context: Context, version = 2) =>
  Uint8Array.from([
    version,
    ...digestOf(context, "sealbound/v2"),
    ...plaintext,
  ]);

const decodeV2Key = (key: string, prefix: string) =>
  new Uint8Array(Buffer.from(key.slice(prefix.length), "base64url"));

type HpkeKey = Parameters<
  typeof hpkeSuite.createSenderContext
>[0]["recipientPublicKey"];

const hpkeSeal = async (
  publicKey: HpkeKey,
  plaintext: Uint8Array
): Promise<Uint8Array> => {
  const sender = await hpkeSuite.createSenderContext({
    info: HPKE_INFO,
    recipientPublicKey: publicKey,
  });

  const ciphertext = new Uint8Array(await sender.seal(plaintext));

  return Uint8Array.from([...new Uint8Array(sender.enc), ...ciphertext]);
};

const hpkeOpen = async (
  privateKey: HpkeKey,
  boxed: Uint8Array
): Promise<Uint8Array> => {
  // X-Wing encapsulation length is 1120 bytes (IANA HPKE KEM 0x647a).
  const enc = boxed.slice(0, 1120);
  const ciphertext = boxed.slice(1120);

  const recipient = await hpkeSuite.createRecipientContext({
    enc,
    info: HPKE_INFO,
    recipientKey: privateKey,
  });

  return new Uint8Array(await recipient.open(ciphertext));
};

describe("a sealed value", () => {
  it("whatever is sealed opens back to the same bytes, for any context", () => {
    hegel.test((tc) => {
      const plaintext = new Uint8Array(tc.draw(gs.binary({ maxSize: 4096 })));
      const context = drawParts(tc);
      expect(
        opener.open(sealer.seal(plaintext, context), context)
      ).toStrictEqual(plaintext);
    });
  });

  it("refuses a one-byte change anywhere in the ciphertext", () => {
    hegel.test(
      (tc) => {
        const plaintext = new Uint8Array(tc.draw(gs.binary({ maxSize: 2048 })));
        const sealed = sealer.seal(plaintext, CONTEXT);

        const index = tc.draw(
          gs.integers({ maxValue: sealed.ciphertext.length - 1, minValue: 0 })
        );

        const altered = new Uint8Array(sealed.ciphertext);
        altered[index] = ((altered[index] ?? 0) + 1) % 256;
        expect(
          refusal(() =>
            opener.open({ ...sealed, ciphertext: altered }, CONTEXT)
          )
        ).toBe("corrupt");
      },
      { testCases: 128 }
    );
  });

  it("the ciphertext doesn't contain the plaintext", () => {
    const secret = encoder.encode("the-secret-nobody-should-read");
    const { ciphertext } = sealer.seal(secret, CONTEXT);
    // Latin-1 maps each byte to one character, so a substring is a byte run.
    expect(Buffer.from(ciphertext).toString("latin1")).not.toContain(
      Buffer.from(secret).toString("latin1")
    );
  });

  it("another key pair can't open it, even when the value is relabelled as its own", () => {
    const stranger = createOpener({ secretKey: other.secretKey });
    const sealed = sealer.seal(new Uint8Array([1, 2, 3]), CONTEXT);
    expect(refusal(() => stranger.open(sealed, CONTEXT))).toBe("unknown_key");
    expect(
      refusal(() =>
        stranger.open({ ...sealed, keyId: stranger.keyId }, CONTEXT)
      )
    ).toBe("corrupt");
  });

  it("relabelled as a retired key the opener also holds, it still doesn't open", () => {
    const both = createOpener({
      retiredSecretKeys: [other.secretKey, v1Keys.secretKey],
      secretKey: keys.secretKey,
    });

    const theirs = createSealer(other.publicKey);
    const sealed = sealer.seal(new Uint8Array([1]), CONTEXT);
    expect(
      refusal(() => both.open({ ...sealed, keyId: theirs.keyId }, CONTEXT))
    ).toBe("corrupt");
    expect(
      refusal(() => both.open({ ...sealed, keyId: v1Sealer.keyId }, CONTEXT))
    ).toBe("corrupt");
  });

  it("opens values of every key it holds (v2 and retired v1), and only those", () => {
    const retiredV2 = generateKeys();

    const v2Box = createSealer(retiredV2.publicKey).seal(
      new Uint8Array([7, 7]),
      CONTEXT
    );

    const v1Box = v1Sealer.seal(new Uint8Array([9, 9]), CONTEXT);

    const rotated = createOpener({
      retiredSecretKeys: [retiredV2.secretKey, v1Keys.secretKey],
      secretKey: keys.secretKey,
    });

    expect(rotated.open(v2Box, CONTEXT)).toStrictEqual(new Uint8Array([7, 7]));
    expect(rotated.open(v1Box, CONTEXT)).toStrictEqual(new Uint8Array([9, 9]));
    expect(
      rotated.open(sealer.seal(new Uint8Array([8]), CONTEXT), CONTEXT)
    ).toStrictEqual(new Uint8Array([8]));
    expect(refusal(() => opener.open(v2Box, CONTEXT))).toBe("unknown_key");
    expect(refusal(() => opener.open(v1Box, CONTEXT))).toBe("unknown_key");
  });

  it("an opener gives the public key its sealers need", () => {
    expect(opener.publicKey).toBe(keys.publicKey);
    expect(opener.keyId).toBe(sealer.keyId);
    expect(v1Opener.publicKey).toBe(v1Keys.publicKey);
    expect(v1Opener.keyId).toBe(v1Sealer.keyId);
  });
});

describe("the context", () => {
  it("a value moved to another context is refused, whatever the two are", () => {
    hegel.test((tc) => {
      // A database writer copies one owner's sealed value onto another's row.
      const plaintext = new Uint8Array(tc.draw(gs.binary({ maxSize: 512 })));
      const owner = drawParts(tc);
      const elsewhere = drawParts(tc);
      tc.assume(JSON.stringify(owner) !== JSON.stringify(elsewhere));
      const sealed = sealer.seal(plaintext, owner);
      expect(refusal(() => opener.open(sealed, elsewhere))).toBe(
        "wrong_context"
      );
    });
  });

  it("parts are kept apart: the same characters split elsewhere are another context", () => {
    hegel.test((tc) => {
      const left = tc.draw(gs.text({ maxSize: 10, minSize: 1 }));
      const right = tc.draw(gs.text({ maxSize: 10, minSize: 2 }));
      const sealed = sealer.seal(new Uint8Array([1]), [left, right]);
      // One character moves from the second part to the first.
      const [moved = ""] = right;
      expect(
        refusal(() =>
          opener.open(sealed, [`${left}${moved}`, right.slice(moved.length)])
        )
      ).toBe("wrong_context");
      expect(refusal(() => opener.open(sealed, [`${left}:${right}`]))).toBe(
        "wrong_context"
      );
    });
  });

  it("one string is the context of that one part", () => {
    const sealed = sealer.seal(new Uint8Array([5]), "user:42");
    expect(opener.open(sealed, ["user:42"])).toStrictEqual(new Uint8Array([5]));
  });

  it.each([
    ["an empty string", ""],
    ["an empty list", []],
    ["a list with an empty part", ["user", ""]],
    ["undefined, as a missing id gives", undefined],
    ["null", null],
    ["a number", 42],
    ["a list with a part that isn't a string", ["user", 42]],
    // TextEncoder writes any lone surrogate as U+FFFD, so two of them would
    // be one context.
    ["a lone surrogate", "user:\uD800"],
  ])("%s is refused, to seal and to open", (_, context) => {
    const sealed = sealer.seal(new Uint8Array([1]), CONTEXT);
    expect(
      refusal(() =>
        asContext(context) ? sealer.seal(new Uint8Array([1]), context) : {}
      )
    ).toBe("invalid_context");
    expect(
      refusal(() => (asContext(context) ? opener.open(sealed, context) : {}))
    ).toBe("invalid_context");
  });
});

describe("what is refused before anything is sealed or opened", () => {
  it.each([
    ["a string, which would be sealed as zeros", "hello"],
    ["an ArrayBuffer", new ArrayBuffer(4)],
    ["an array of numbers", [1, 2, 3]],
    ["nothing", undefined],
  ])("a value that is %s", (_, value) => {
    expect(
      refusal(() => (asBytes(value) ? sealer.seal(value, CONTEXT) : {}))
    ).toBe("invalid_value");
  });

  it("a v2 secret key passed to createSealer, or a v2 public key passed to createOpener", () => {
    expect(refusal(() => createSealer(keys.secretKey))).toBe("invalid_key");
    expect(refusal(() => createOpener({ secretKey: keys.publicKey }))).toBe(
      "invalid_key"
    );
  });

  it("a v2 key with the wrong byte length or non-base64url characters", () => {
    hegel.test((tc) => {
      const bytes = tc.draw(gs.binary({ maxSize: 64 }));
      tc.assume(bytes.length !== 32);
      const encoded = Buffer.from(bytes).toString("base64url");
      expect(
        refusal(() => createOpener({ secretKey: `sb2sk_${encoded}` }))
      ).toBe("invalid_key");
      expect(refusal(() => createSealer(`sb2pk_${encoded}`))).toBe(
        "invalid_key"
      );
    });
    // Standard base64 padding is refused for v2 keys.
    expect(
      refusal(() =>
        createOpener({
          secretKey: `sb2sk_${Buffer.from(decodeV2Key(keys.secretKey, "sb2sk_")).toString("base64")}`,
        })
      )
    ).toBe("invalid_key");
    expect(
      refusal(() =>
        createSealer(
          `sb2pk_${Buffer.from(decodeV2Key(keys.publicKey, "sb2pk_")).toString("base64")}`
        )
      )
    ).toBe("invalid_key");
  });

  it("a v2 public key with an invalid ML-KEM-768 modulus (FIPS 203, section 7.2)", () => {
    const bytes = decodeV2Key(keys.publicKey, "sb2pk_");
    // Three 0xff bytes encode two 12-bit integers of 4095, above q = 3329.
    bytes.fill(0xff, 0, 3);
    expect(
      refusal(() =>
        createSealer(`sb2pk_${Buffer.from(bytes).toString("base64url")}`)
      )
    ).toBe("invalid_key");
  });

  it("a v2 public key whose X25519 half is low-order or non-canonical (RFC 7748)", () => {
    // Low-order X25519 tail (RFC 7748, section 6.1).
    const lowOrder = decodeV2Key(keys.publicKey, "sb2pk_");
    lowOrder.fill(0x00, 1184, 1216);
    expect(
      refusal(() =>
        createSealer(`sb2pk_${Buffer.from(lowOrder).toString("base64url")}`)
      )
    ).toBe("invalid_key");

    // Top bit set on the X25519 tail (RFC 7748, section 5).
    const topBit = decodeV2Key(keys.publicKey, "sb2pk_");
    topBit[1215] = (topBit[1215] ?? 0) + 0x80;
    expect(
      refusal(() =>
        createSealer(`sb2pk_${Buffer.from(topBit).toString("base64url")}`)
      )
    ).toBe("invalid_key");

    // At or above 2^255 - 19 (RFC 7748, section 4.1).
    const nonCanonical = decodeV2Key(keys.publicKey, "sb2pk_");
    nonCanonical.fill(0xff, 1184, 1216);
    nonCanonical[1184] = 0xf0;
    nonCanonical[1215] = 0x7f;
    expect(
      refusal(() =>
        createSealer(`sb2pk_${Buffer.from(nonCanonical).toString("base64url")}`)
      )
    ).toBe("invalid_key");
  });

  it("a v2 key in another base64url spelling of the same bytes is refused (RFC 4648, section 3.5)", () => {
    const ALPHABET =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    // 1216 bytes leave 4 spare bits in the last character.
    const pkLast = keys.publicKey.at(-1) ?? "";

    const pkRespelled = `${keys.publicKey.slice(0, -1)}${ALPHABET.charAt(
      Math.floor(ALPHABET.indexOf(pkLast) / 16) * 16 +
        ((ALPHABET.indexOf(pkLast) + 1) % 16)
    )}`;

    expect(
      Buffer.from(pkRespelled.slice("sb2pk_".length), "base64url")
    ).toStrictEqual(Buffer.from(decodeV2Key(keys.publicKey, "sb2pk_")));
    expect(refusal(() => createSealer(pkRespelled))).toBe("invalid_key");

    // 32 bytes leave 2 spare bits in the last character.
    const skLast = keys.secretKey.at(-1) ?? "";

    const skRespelled = `${keys.secretKey.slice(0, -1)}${ALPHABET.charAt(
      Math.floor(ALPHABET.indexOf(skLast) / 4) * 4 +
        ((ALPHABET.indexOf(skLast) + 1) % 4)
    )}`;

    expect(
      Buffer.from(skRespelled.slice("sb2sk_".length), "base64url")
    ).toStrictEqual(Buffer.from(decodeV2Key(keys.secretKey, "sb2sk_")));
    expect(refusal(() => createOpener({ secretKey: skRespelled }))).toBe(
      "invalid_key"
    );
  });

  it("a legacy v1 key that isn't 32 bytes of standard base64", () => {
    hegel.test((tc) => {
      const bytes = tc.draw(gs.binary({ maxSize: 64 }));
      tc.assume(bytes.length !== 32);
      const key = Buffer.from(bytes).toString("base64");
      expect(refusal(() => createSealer(key))).toBe("invalid_key");
      expect(refusal(() => createOpener({ secretKey: key }))).toBe(
        "invalid_key"
      );
    });
    // base64url, which standard base64 isn't.
    expect(
      refusal(() =>
        createSealer(
          Buffer.from(v1Keys.publicKey, "base64").toString("base64url")
        )
      )
    ).toBe("invalid_key");
  });

  it("a legacy v1 public key nothing can be sealed to: the point of order one", () => {
    // All zeros is a point of low order (RFC 7748, section 6.1).
    expect(
      refusal(() => createSealer(Buffer.alloc(32).toString("base64")))
    ).toBe("invalid_key");
  });

  it("a legacy v1 public key with its top bit set, another spelling of the same key", () => {
    const bytes = Buffer.from(v1Keys.publicKey, "base64");
    // X25519 masks the top bit of the last byte (RFC 7748, section 5).
    bytes[31] = (bytes[31] ?? 0) + 0x80;
    expect(refusal(() => createSealer(bytes.toString("base64")))).toBe(
      "invalid_key"
    );
  });

  it.each([
    ["nothing", null],
    [
      "a ciphertext as a string, as a text column returns it",
      { ciphertext: "AAAA", keyId: sealer.keyId },
    ],
    [
      "a ciphertext as an array of numbers",
      { ciphertext: [1, 2], keyId: sealer.keyId },
    ],
    [
      "a key id that isn't a valid key id",
      {
        ciphertext: new Uint8Array(1200),
        keyId: `${sealer.keyId}\nforged log line`,
      },
    ],
  ])("a sealed value that is %s", (_, sealed) => {
    expect(
      refusal(() => (asSealed(sealed) ? opener.open(sealed, CONTEXT) : {}))
    ).toBe("malformed");
  });
});

/**
 * RFC 9180 HPKE Base Mode with X-Wing (IANA 0x647a) + HKDF-SHA256 (0x0001) +
 * ChaCha20Poly1305 (0x0003), verified both ways against `@hpke/*`.
 */
describe("compatibility with RFC 9180 HPKE X-Wing", () => {
  const publicKeyBytes = decodeV2Key(keys.publicKey, "sb2pk_");
  const secretKeyBytes = decodeV2Key(keys.secretKey, "sb2sk_");

  const oraclePublicKeyPromise =
    hpkeSuite.kem.deserializePublicKey(publicKeyBytes);

  const oraclePrivateKeyPromise =
    hpkeSuite.kem.deserializePrivateKey(secretKeyBytes);

  it("a generated key pair is a valid X-Wing key pair, with the key id computed from its public key", async () => {
    const oraclePublicKey = await oraclePublicKeyPromise;

    const serialized = new Uint8Array(
      await hpkeSuite.kem.serializePublicKey(oraclePublicKey)
    );

    expect(serialized).toStrictEqual(publicKeyBytes);
    expect(sealer.keyId).toBe(
      `v2_${to_hex(sodium.crypto_generichash(8, publicKeyBytes, null))}`
    );
  });

  it("opens what @hpke sealed", async () => {
    const oraclePublicKey = await oraclePublicKeyPromise;

    await hegel.testAsync(
      async (tc) => {
        const plaintext = new Uint8Array(tc.draw(gs.binary({ maxSize: 1024 })));
        const context = drawParts(tc);

        const ciphertext = await hpkeSeal(
          oraclePublicKey,
          framedV2(plaintext, context)
        );

        expect(
          opener.open({ ciphertext, keyId: opener.keyId }, context)
        ).toStrictEqual(plaintext);
      },
      { testCases: 40 }
    );
  });

  it("is opened by @hpke", async () => {
    const oraclePrivateKey = await oraclePrivateKeyPromise;

    await hegel.testAsync(
      async (tc) => {
        const plaintext = new Uint8Array(tc.draw(gs.binary({ maxSize: 1024 })));
        const context = drawParts(tc);
        const { ciphertext } = sealer.seal(plaintext, context);
        await expect(
          hpkeOpen(oraclePrivateKey, ciphertext)
        ).resolves.toStrictEqual(framedV2(plaintext, context));
      },
      { testCases: 40 }
    );
  });

  it("refuses a v2 box whose layout has another version, sealed for the same context", async () => {
    const oraclePublicKey = await oraclePublicKeyPromise;

    await hegel.testAsync(
      async (tc) => {
        const version = tc.draw(gs.integers({ maxValue: 255, minValue: 0 }));
        tc.assume(version !== 2);

        const ciphertext = await hpkeSeal(
          oraclePublicKey,
          framedV2(new Uint8Array([9]), CONTEXT, version)
        );

        expect(
          refusal(() =>
            opener.open({ ciphertext, keyId: opener.keyId }, CONTEXT)
          )
        ).toBe("unsupported_version");
      },
      { testCases: 30 }
    );
  });

  it("refuses a v2 box that holds less than a version and a digest", async () => {
    const oraclePublicKey = await oraclePublicKeyPromise;

    await hegel.testAsync(
      async (tc) => {
        // 1 byte of version and 32 of digest come before any value.
        const short = new Uint8Array(tc.draw(gs.binary({ maxSize: 32 })));
        const ciphertext = await hpkeSeal(oraclePublicKey, short);
        expect(
          refusal(() =>
            opener.open({ ciphertext, keyId: opener.keyId }, CONTEXT)
          )
        ).toBe("malformed");
      },
      { testCases: 20 }
    );
  });

  it("opens a value sealed by @hpke/core 1.10.1 + @hpke/hybridkem-x-wing 0.7.1 on 2026-12-14, as every later version must", () => {
    // Contract: frozen v2 HPKE X-Wing vector derived from seed bytes 0..31,
    // context ["user", "42", "api-token"], plaintext "correct horse battery staple".
    const frozen = createOpener({
      secretKey: "sb2sk_afB8iEDOgAJNswk5iCw9W7ycmLPjHkUT69LKm0UDzdM",
    });

    const sealed = decode(
      "sb2.v2_b566ed80c0110de4.gmSFSS_vAYXdg1fKyaZzGKmXkSuATJ_kxzAkemcOJ0UICR0OWgR9No4bE__GQk--NyHvARnKxOh9bsO_HyHGLWJ-6Cc424Y1syt3OMt7xpEGiWSeUA5cG-uRywo_BEAn6_P7i5Y2s3XZ4f_qT8Snjk3yV7JU0ySbSw72pr6e_l9eJCrzvCBGzdvgm1U8MM1vlhmOkKh1eNc_yy_z5g4ReX0ydi2IHXGpKo3AMA-ltFy6khVK5YYfF4PR56OFMDyOLO8ryiKHc7oGxLoGMWb1p85MAidMy-OMuwFxKpCIG19-CdLZ6Mfpm8Pd41uvyrkGwhNz3CTUlInndQKAgHVCp7DtCwl3pEFDIMs2ZWTtkTeM6ERH_LqD2z83CAaUXfNSMK4CgWn-sfFMuPQXT3gA7iSRTg0nFxAMozAGBWMpU3HauvTI8SvkuXIZ6IJlQ41wD3aNewGNw3xVnHdHsN5sO49lCMwsunjsZO4TF20DnyOUaNE_v-NuVNOKnVYoNyiLZW0RBhonkwvRzGClYYPYUNWOK_9j3zXTiy9MQ7xVNVzoZhHUwSWkdFJosY5NgW-APS6mKF579TjUGGH2rH2WOS8TrG189bHwO5jrWF9ORmVRpFDikSgfSfOYtYAo9qwL9yJUst4UxuO1rfIuwygO-NkDhO4StQQq8ySqnFtEOE3jWAilr8QxS2z6bg_erVWWnpg4EqHwJxVpssZ8EpriXzslMTF5c4LPoLWfCZJ5fPoK5VPu-jn7tvrm-4QJNnVoFtJZGsVqbw48PFpgZdeVBvO95zy0m4SqrNz8X0cjB_OUfqCP9BJ_ZagBuuYy4kpKzUAt-Z1fFvBuaw3n9_4vUCGwJ7yCDp-hwZjY_sUMQSpWPBeVeAUon7aU9wOFwp5xdAi87x8_wvHr0QlWr3guxgWFhwC77QYSTzwpC2D-fZWhGEn02MiztoA5cgAWg4kVHuksXkLks-tTe2UMeAOOmvxuuoI9AtYv6d5atfBr-L5iDOnj9iTIBjqA7Ro47F11CSBKLuhcylhorEh1Fa8a3p2cibUqlJxTDCTDzhAVcLPhV16gQBqWFKmhUl9TePPCCWC-b98QDikC5S1KNNNCmxMrTjyA0xoFEWW2dvx69Z9kSY1iVcBmyKwaK7Xifu91iOB2D7g9Eq9c1wCTLV1DLp3dQpgqFESkgUjWBoctQFYlg4mHJdlmJU7T-bd3TOxZyVZH5zGdPSxmOd-MYJZYNvbPrQMK9dTFw7-spcKbNiSwKheYR-NwRm3Mb7Njk5bBMLK6NCmuwU-ZZqYBOupXuifZCa9QZ3tPxkFfcc8cCL1cRaJDDMToS7YA1h21qYngIcCvbIqwjh0N0nant10-H9Fr0GGfHJ4MUjQUj_46u-tmeTR2D83LxzExBvhlshmQ2OkYzwBH6sDWU_6-Q5GSSshxGZ0OOWvdvgQf86tfaRRbA_-LtqgqEkGYF4SM7YOpZGEEUF46xOW1PkD6CmZeS58WkAmECcaAath0736CAR95GXaSbgQQGJvpe5J6zVNvN-04nMgasCFEo1ggb7uWxIw_SexEgqzY7xFslptg5FCyu3Hf2vAlzh7gARd9"
    );

    expect(frozen.keyId).toBe("v2_b566ed80c0110de4");
    expect(
      new TextDecoder().decode(frozen.open(sealed, ["user", "42", "api-token"]))
    ).toBe("correct horse battery staple");
  });

  it("a v2 box whose X25519 ephemeral key is a point of low order opens to nothing", () => {
    hegel.test((tc) => {
      // All zeros is a point of low order (RFC 7748, section 6.1).
      const mlkemCt = tc.draw(gs.binary({ maxSize: 1088, minSize: 1088 }));
      const rest = tc.draw(gs.binary({ maxSize: 200, minSize: 49 }));

      const ciphertext = Uint8Array.from([
        ...mlkemCt,
        ...new Uint8Array(32),
        ...rest,
      ]);

      expect(
        refusal(() => opener.open({ ciphertext, keyId: opener.keyId }, CONTEXT))
      ).toBe("corrupt");
    });
  });
});

/**
 * libsodium is the oracle for the legacy v1 format: what it seals must keep
 * opening here, and what a v1 sealer seals must open there.
 */
describe("compatibility with legacy v1 libsodium sealed boxes", () => {
  const publicKey = Buffer.from(v1Keys.publicKey, "base64");
  const secretKey = Buffer.from(v1Keys.secretKey, "base64");

  it("computes the same v1 public key and key id as libsodium", () => {
    expect(sodium.crypto_scalarmult_base(secretKey)).toStrictEqual(
      new Uint8Array(publicKey)
    );
    expect(v1Sealer.keyId).toBe(
      to_hex(sodium.crypto_generichash(8, publicKey, null))
    );
  });

  it("opens what libsodium sealed", () => {
    hegel.test((tc) => {
      const plaintext = new Uint8Array(tc.draw(gs.binary({ maxSize: 1024 })));
      const context = drawParts(tc);

      const ciphertext = sodium.crypto_box_seal(
        framedV1(plaintext, context),
        publicKey
      );

      expect(
        v1Opener.open({ ciphertext, keyId: v1Opener.keyId }, context)
      ).toStrictEqual(plaintext);
    });
  });

  it("is opened by libsodium", () => {
    hegel.test((tc) => {
      const plaintext = new Uint8Array(tc.draw(gs.binary({ maxSize: 1024 })));
      const context = drawParts(tc);
      const { ciphertext } = v1Sealer.seal(plaintext, context);
      expect(
        sodium.crypto_box_seal_open(ciphertext, publicKey, secretKey)
      ).toStrictEqual(framedV1(plaintext, context));
    });
  });

  it("refuses a v1 box whose layout has another version, sealed for the same context", () => {
    hegel.test((tc) => {
      const version = tc.draw(gs.integers({ maxValue: 255, minValue: 0 }));
      tc.assume(version !== 1);

      const ciphertext = sodium.crypto_box_seal(
        framedV1(new Uint8Array([9]), CONTEXT, version),
        publicKey
      );

      expect(
        refusal(() =>
          v1Opener.open({ ciphertext, keyId: v1Opener.keyId }, CONTEXT)
        )
      ).toBe("unsupported_version");
    });
  });

  it("opens a value sealed by libsodium 0.8.4 on 2026-11-12, as every later version must", () => {
    // The key pair is libsodium's crypto_box_seed_keypair of the bytes 0 to
    // 31, and the box its crypto_box_seal of 0x01, the digest of
    // ["user", "42", "api-token"] and the text below.
    const frozen = createOpener({
      secretKey: "PZTupJxYCu+BaTV2K+BJVZ1tFEDe3hLmoSXxhB//jm8=",
    });

    const sealed = decode(
      "sb1.ddf8df3f8ebe4091.oB0OU52zEzjsI-iRS8_kr0YgHlleCymYmpRM9Fq6fHaJic_V89vT9BPuW5T--wOqnj3Gwi-Ts_3zFdK130JBwquHnJvoV9RAcqkB3NKk6h0JW6joEO2JTT14ed-CqBVjd5cGcEo3T_hl4HzCTA"
    );

    expect(frozen.publicKey).toBe(
      "RwHQhIhFH1RaQJ+1iuPlhYHKQKw/fxFGmM1x3qxzygE="
    );
    expect(
      new TextDecoder().decode(frozen.open(sealed, ["user", "42", "api-token"]))
    ).toBe("correct horse battery staple");
  });

  it("a legacy v1 box that holds less than a version and a digest is refused", () => {
    hegel.test((tc) => {
      // 1 byte of version and 32 of digest come before any value.
      const short = new Uint8Array(tc.draw(gs.binary({ maxSize: 32 })));
      const ciphertext = sodium.crypto_box_seal(short, publicKey);
      expect(
        refusal(() =>
          v1Opener.open({ ciphertext, keyId: v1Opener.keyId }, CONTEXT)
        )
      ).toBe("malformed");
    });
  });

  it("a legacy v1 box whose one-time key is a point of low order opens to nothing", () => {
    hegel.test((tc) => {
      // All zeros is a point of low order (RFC 7748, section 6.1).
      const rest = tc.draw(gs.binary({ maxSize: 200, minSize: 49 }));
      const ciphertext = Uint8Array.from([...new Uint8Array(32), ...rest]);
      expect(
        refusal(() =>
          v1Opener.open({ ciphertext, keyId: v1Opener.keyId }, CONTEXT)
        )
      ).toBe("corrupt");
    });
  });
});

describe("re-sealing", () => {
  const retired = generateKeys();

  const rotated = createOpener({
    retiredSecretKeys: [retired.secretKey, v1Keys.secretKey],
    secretKey: keys.secretKey,
  });

  const old = createSealer(retired.publicKey);

  it("moves a value of a retired v2 key to the current one, readable by the new opener alone", () => {
    const box = old.seal(new Uint8Array([1, 2]), CONTEXT);
    const moved = reseal({ opener: rotated, sealer }, box, CONTEXT);
    expect(moved?.keyId).toBe(sealer.keyId);
    expect(opener.open(moved ?? box, CONTEXT)).toStrictEqual(
      new Uint8Array([1, 2])
    );
  });

  it("moves a legacy v1 value onto a v2 post-quantum key", () => {
    hegel.test((tc) => {
      const plaintext = new Uint8Array(tc.draw(gs.binary({ maxSize: 512 })));
      const context = drawParts(tc);
      const legacy = v1Sealer.seal(plaintext, context);
      const moved = reseal({ opener: rotated, sealer }, legacy, context);
      expect(moved?.keyId).toBe(sealer.keyId);
      expect(moved ? encode(moved) : "").toMatch(/^sb2\.v2_[0-9a-f]{16}\./u);
      expect(opener.open(moved ?? legacy, context)).toStrictEqual(plaintext);
    });
  });

  it("leaves a value that is already on the current key", () => {
    const box = sealer.seal(new Uint8Array([1]), CONTEXT);
    expect(reseal({ opener, sealer }, box, CONTEXT)).toBeNull();
  });

  it("refuses to re-seal a value that belongs to another context", () => {
    const theirs = sealer.seal(new Uint8Array([1]), ["user", "b", "api-token"]);
    expect(
      refusal(() => reseal({ opener, sealer }, theirs, CONTEXT) ?? {})
    ).toBe("wrong_context");
  });

  it("refuses a sealer still on the old key, which would call every old value current", () => {
    const box = old.seal(new Uint8Array([1]), CONTEXT);
    expect(
      refusal(
        () => reseal({ opener: rotated, sealer: old }, box, CONTEXT) ?? {}
      )
    ).toBe("key_mismatch");
  });

  it("refuses a sealer for a key the opener doesn't hold, which nothing could open again", () => {
    const box = sealer.seal(new Uint8Array([1]), CONTEXT);
    expect(
      refusal(
        () =>
          reseal(
            { opener, sealer: createSealer(other.publicKey) },
            box,
            CONTEXT
          ) ?? {}
      )
    ).toBe("key_mismatch");
  });
});

describe("a sealed value as text", () => {
  it("comes back from its text as it was", () => {
    hegel.test((tc) => {
      const sealed = sealer.seal(
        new Uint8Array(tc.draw(gs.binary({ maxSize: 2048 }))),
        CONTEXT
      );

      const text = encode(sealed);
      expect(decode(text)).toStrictEqual(sealed);
      // The prefix, the v2 key id and unpadded base64url, between dots.
      expect(text).toMatch(/^sb2\.v2_[0-9a-f]{16}\.[A-Za-z0-9_-]+$/u);
    });
  });

  it("encodes and decodes legacy v1 values with the sb1 prefix", () => {
    hegel.test((tc) => {
      const sealed = v1Sealer.seal(
        new Uint8Array(tc.draw(gs.binary({ maxSize: 1024 }))),
        CONTEXT
      );

      const text = encode(sealed);
      expect(decode(text)).toStrictEqual(sealed);
      expect(text).toMatch(/^sb1\.[0-9a-f]{16}\.[A-Za-z0-9_-]+$/u);
    });
  });

  it("is the ciphertext in base64url, as Node writes it", () => {
    hegel.test((tc) => {
      const sealed = sealer.seal(
        new Uint8Array(tc.draw(gs.binary({ maxSize: 512 }))),
        CONTEXT
      );

      expect(encode(sealed)).toBe(
        `sb2.${sealed.keyId}.${Buffer.from(sealed.ciphertext).toString("base64url")}`
      );
    });
  });

  it.each([
    ["another prefix", "sb3.v2_0123456789abcdef.AAAA"],
    ["a v1 key id under sb2", "sb2.0123456789abcdef.AAAA"],
    ["a v2 key id under sb1", "sb1.v2_0123456789abcdef.AAAA"],
    ["no key id", "sb2..AAAA"],
    ["a key id in capitals", "sb2.v2_0123456789ABCDEF.AAAA"],
    ["standard base64, with its padding", "sb2.v2_0123456789abcdef.AA=="],
    ["a length base64 never has", "sb2.v2_0123456789abcdef.AAAAA"],
    ["a fourth part", "sb2.v2_0123456789abcdef.AAAA.AAAA"],
    ["not a string", 42],
  ])("text with %s is refused", (_, text) => {
    expect(refusal(() => (asText(text) ? decode(text) : {}))).toBe("malformed");
  });
});

describe("what the second review found", () => {
  it("text that isn't the one encode writes is refused, though base64 would read it", () => {
    hegel.test((tc) => {
      // The v2 box adds 1169 bytes (1120-byte enc, 16-byte tag, version and
      // 32-byte digest); 1169 % 3 === 2, so adding 3k + 2 plaintext bytes
      // yields ciphertext.length % 3 === 1, leaving 4 spare bits in the last
      // base64url character (RFC 4648, section 3.5).
      const sealed = sealer.seal(
        new Uint8Array(
          3 * tc.draw(gs.integers({ maxValue: 40, minValue: 0 })) + 2
        ),
        CONTEXT
      );

      const text = encode(sealed);
      const last = text.at(-1) ?? "";

      const ALPHABET =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

      const spelling = tc.draw(gs.integers({ maxValue: 15, minValue: 1 }));

      // Another character with the same top two bits.
      const respelled = ALPHABET.charAt(
        Math.floor(ALPHABET.indexOf(last) / 16) * 16 +
          ((ALPHABET.indexOf(last) + spelling) % 16)
      );

      expect(sealed.ciphertext.length % 3).toBe(1);
      expect(refusal(() => decode(`${text.slice(0, -1)}${respelled}`))).toBe(
        "malformed"
      );
    });
  });

  it("a value longer than one chunk is written as Node writes it", () => {
    hegel.test(
      (tc) => {
        // encode turns bytes into characters 32,768 at a time.
        const size = tc.draw(
          gs.integers({ maxValue: 100_000, minValue: 32_769 })
        );

        const sealed = sealer.seal(new Uint8Array(size).fill(7), CONTEXT);
        expect(encode(sealed)).toBe(
          `sb2.${sealed.keyId}.${Buffer.from(sealed.ciphertext).toString("base64url")}`
        );
        expect(opener.open(decode(encode(sealed)), CONTEXT)).toHaveLength(size);
      },
      { testCases: 10 }
    );
  });

  it.each([
    ["a ciphertext as a string", { ciphertext: "AAAA", keyId: sealer.keyId }],
    ["nothing", null],
  ])("encode refuses %s", (_, sealed) => {
    expect(refusal(() => (asSealed(sealed) ? encode(sealed) : {}))).toBe(
      "malformed"
    );
  });

  it("bytes made in another realm are bytes", () => {
    const foreign: unknown = vm.runInNewContext("new Uint8Array([1, 2, 3])");
    expect(foreign).not.toBeInstanceOf(Uint8Array);
    const sealed = asBytes(foreign) ? sealer.seal(foreign, CONTEXT) : null;
    expect(sealed && opener.open(sealed, CONTEXT)).toStrictEqual(
      new Uint8Array([1, 2, 3])
    );
  });

  it("a legacy v1 public key that isn't below the field's prime, another spelling of a smaller one", () => {
    hegel.test((tc) => {
      // 2^255 - 19 is 0xed, thirty 0xff and 0x7f, little-endian (RFC 7748,
      // section 4.1). The offsets 2 to 18 spell the numbers 2 to 18 again.
      const offset = tc.draw(gs.integers({ maxValue: 18, minValue: 2 }));
      const bytes = Buffer.alloc(32, 0xff);
      bytes[0] = 0xed + offset;
      bytes[31] = 0x7f;
      expect(refusal(() => createSealer(bytes.toString("base64")))).toBe(
        "invalid_key"
      );
    });
  });

  it.each([
    ["nothing", undefined],
    ["null", null],
    [
      "retired keys that aren't a list",
      { retiredSecretKeys: 5, secretKey: keys.secretKey },
    ],
    [
      "retired keys as one string",
      { retiredSecretKeys: keys.secretKey, secretKey: keys.secretKey },
    ],
    ["no secret key", {}],
  ])("an opener made from %s is refused", (_, options) => {
    expect(refusal(() => (asKeys(options) ? createOpener(options) : {}))).toBe(
      "invalid_key"
    );
  });

  it.each([
    ["nothing", null],
    ["an opener and a sealer that aren't", { opener: {}, sealer: {} }],
    ["no sealer", { opener }],
  ])("reseal with %s for its tools is refused", (_, tools) => {
    const sealed = sealer.seal(new Uint8Array([1]), CONTEXT);
    expect(
      refusal(() =>
        asTools(tools) ? (reseal(tools, sealed, CONTEXT) ?? {}) : {}
      )
    ).toBe("malformed");
  });

  it.each([
    // A list of three with nothing in its second place.
    [
      "a hole in its list",
      Object.assign(Array.from<string>({ length: 0 }), {
        0: "user",
        2: "api-token",
      }),
    ],
  ])("a context with %s is refused", (_, context) => {
    expect(
      refusal(() =>
        asContext(context) ? sealer.seal(new Uint8Array([1]), context) : {}
      )
    ).toBe("invalid_context");
  });
});

describe("what the third review found", () => {
  it("reseal checks what the sealer made, whatever the sealer says its key is", () => {
    const retired = generateKeys();

    const rotated = createOpener({
      retiredSecretKeys: [retired.secretKey],
      secretKey: keys.secretKey,
    });

    const old = createSealer(retired.publicKey);
    // A sealer of the caller's own, which names the current key and seals
    // with the retired one.
    const lying = { keyId: rotated.keyId, seal: old.seal };
    const box = old.seal(new Uint8Array([1]), CONTEXT);
    expect(
      refusal(
        () => reseal({ opener: rotated, sealer: lying }, box, CONTEXT) ?? {}
      )
    ).toBe("key_mismatch");
  });

  it("reseal opens what the sealer made: a sealer that relabels its output, seals for another context or seals another value is refused", () => {
    const retired = generateKeys();

    const rotated = createOpener({
      retiredSecretKeys: [retired.secretKey],
      secretKey: keys.secretKey,
    });

    const old = createSealer(retired.publicKey);
    const box = old.seal(new Uint8Array([1]), CONTEXT);

    const relabelling = {
      keyId: rotated.keyId,
      seal: (plaintext: Uint8Array, context: Context) => ({
        ...old.seal(plaintext, context),
        keyId: rotated.keyId,
      }),
    };

    const elsewhere = {
      keyId: rotated.keyId,
      seal: (plaintext: Uint8Array) => sealer.seal(plaintext, "elsewhere"),
    };

    const swapping = {
      keyId: rotated.keyId,
      seal: (_plaintext: Uint8Array, context: Context) =>
        sealer.seal(new Uint8Array([2]), context),
    };

    expect(
      [relabelling, elsewhere, swapping].map((custom) =>
        refusal(
          () => reseal({ opener: rotated, sealer: custom }, box, CONTEXT) ?? {}
        )
      )
    ).toStrictEqual(["key_mismatch", "key_mismatch", "key_mismatch"]);
  });

  it("a sealer and an opener can't be changed after they are made", () => {
    expect([Object.isFrozen(sealer), Object.isFrozen(opener)]).toStrictEqual([
      true,
      true,
    ]);
  });

  it("a context of more parts than a function takes arguments is sealed and opened like any other", () => {
    // 70,000 parts overflowed the stack when they were passed as arguments.
    const many = Array.from({ length: 70_000 }, (_, index) => String(index));
    const sealed = sealer.seal(new Uint8Array([4]), many);
    expect(opener.open(sealed, many)).toStrictEqual(new Uint8Array([4]));
    expect(refusal(() => opener.open(sealed, many.slice(1)))).toBe(
      "wrong_context"
    );
  });

  const named = {
    length: 3,
    subarray: () => [1, 2, 3],
    [Symbol.toStringTag]: "Uint8Array",
  };

  it.each([
    ["an object that names itself a Uint8Array", named],
    ["bytes of another width", new Uint16Array([1, 2, 3])],
  ])("%s is no value to seal", (_, fake) => {
    expect(
      refusal(() => (asBytes(fake) ? sealer.seal(fake, CONTEXT) : {}))
    ).toBe("invalid_value");
  });

  it.each([
    [
      "an object that names itself a Uint8Array",
      { ciphertext: named, keyId: sealer.keyId },
    ],
    [
      "bytes of another width",
      { ciphertext: new Uint16Array([1, 2, 3]), keyId: sealer.keyId },
    ],
  ])("%s is no ciphertext", (_, sealed) => {
    expect(refusal(() => (asSealed(sealed) ? encode(sealed) : {}))).toBe(
      "malformed"
    );
  });

  it("a legacy v1 key in another base64 spelling of the same bytes is refused", () => {
    // 32 bytes leave the last character before the padding two spare bits
    // (RFC 4648, section 3.5), so three other characters read the same.
    const ALPHABET =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    const last = v1Keys.publicKey.at(-2) ?? "";
    const respelled = `${v1Keys.publicKey.slice(0, -2)}${ALPHABET.charAt(ALPHABET.indexOf(last) + 1)}=`;
    expect(Buffer.from(respelled, "base64")).toStrictEqual(
      Buffer.from(v1Keys.publicKey, "base64")
    );
    expect(refusal(() => createSealer(respelled))).toBe("invalid_key");
  });
});

describe("what the fourth review found", () => {
  const retired = generateKeys();

  const rotated = createOpener({
    retiredSecretKeys: [retired.secretKey],
    secretKey: keys.secretKey,
  });

  const old = createSealer(retired.publicKey);

  it("a sealer that changes the bytes or the context it is handed changes nothing reseal checks", () => {
    const changingBytes = {
      keyId: rotated.keyId,
      seal: (plaintext: Uint8Array, context: Context) => {
        plaintext.fill(9);

        return sealer.seal(plaintext, context);
      },
    };

    const changingContext = {
      keyId: rotated.keyId,
      seal: (plaintext: Uint8Array, context: Context) => {
        Object.assign(context, { 1: "b" });

        return sealer.seal(plaintext, context);
      },
    };

    const context = ["user", "a", "api-token"];
    const box = old.seal(new Uint8Array([1]), context);
    expect(
      [changingBytes, changingContext].map((custom) =>
        refusal(
          () => reseal({ opener: rotated, sealer: custom }, box, context) ?? {}
        )
      )
    ).toStrictEqual(["key_mismatch", "key_mismatch"]);
    // The caller's own list is as it was: the sealer was handed a copy.
    expect(context).toStrictEqual(["user", "a", "api-token"]);
  });

  it("a sealed value's fields are read once each, so one that answers differently each time is read as it first answered", () => {
    const box = sealer.seal(new Uint8Array([3]), CONTEXT);
    let reads = 0;

    const shifting = {
      ciphertext: box.ciphertext,
      get keyId() {
        reads += 1;

        return reads === 1 ? box.keyId : "v2_0000000000000000";
      },
    };

    expect(opener.open(shifting, CONTEXT)).toStrictEqual(new Uint8Array([3]));
    expect(reads).toBe(1);
  });

  it("a v2 ciphertext shorter than any this library seals is no sealed value, as bytes or as text", () => {
    hegel.test((tc) => {
      // The shortest v2 box is 1169 bytes: 1120-byte X-Wing enc, 16-byte tag,
      // 1-byte version and 32-byte digest, around a value of no bytes.
      const short = new Uint8Array(tc.draw(gs.binary({ maxSize: 1168 })));
      const text = `sb2.${sealer.keyId}.${Buffer.from(short).toString("base64url")}`;
      expect([
        refusal(() =>
          opener.open({ ciphertext: short, keyId: opener.keyId }, CONTEXT)
        ),
        refusal(() => decode(text)),
      ]).toStrictEqual(["malformed", "malformed"]);
    });
  });

  it("a legacy v1 ciphertext shorter than any this library seals is no sealed value, as bytes or as text", () => {
    hegel.test((tc) => {
      // The shortest v1 box is 81 bytes: 32-byte key, 16-byte tag, 1-byte
      // version and 32-byte digest, around a value of no bytes.
      const short = new Uint8Array(tc.draw(gs.binary({ maxSize: 80 })));
      const text = `sb1.${v1Sealer.keyId}.${Buffer.from(short).toString("base64url")}`;
      expect([
        refusal(() =>
          v1Opener.open({ ciphertext: short, keyId: v1Opener.keyId }, CONTEXT)
        ),
        refusal(() => decode(text)),
      ]).toStrictEqual(["malformed", "malformed"]);
    });
  });

  it("the shortest values there are, of no bytes, are sealed, written and opened in v2 and v1", () => {
    const sealedV2 = sealer.seal(new Uint8Array(0), CONTEXT);
    // 1120 + 16 + 1 + 32, the v2 box around nothing.
    expect(sealedV2.ciphertext).toHaveLength(1169);
    expect(opener.open(decode(encode(sealedV2)), CONTEXT)).toHaveLength(0);

    const sealedV1 = v1Sealer.seal(new Uint8Array(0), CONTEXT);
    // 32 + 16 + 1 + 32, the v1 box around nothing.
    expect(sealedV1.ciphertext).toHaveLength(81);
    expect(v1Opener.open(decode(encode(sealedV1)), CONTEXT)).toHaveLength(0);
  });
});

describe("what the v2 review found", () => {
  it.each([
    ["undefined", undefined],
    ["null", null],
    ["a number", 42],
    ["a Set instead of an Array", new Set(CONTEXT)],
  ])("reseal refuses a context that is %s as invalid_context", (_, context) => {
    const sealed = sealer.seal(new Uint8Array([1]), CONTEXT);
    expect(
      refusal(() =>
        asContext(context)
          ? (reseal({ opener, sealer }, sealed, context) ?? {})
          : {}
      )
    ).toBe("invalid_context");
  });

  it("a legacy v1 ciphertext of v2 length relabelled with a v2 key id is refused as corrupt", () => {
    const both = createOpener({
      retiredSecretKeys: [v1Keys.secretKey],
      secretKey: keys.secretKey,
    });

    // 1200 bytes of plaintext puts the v1 ciphertext well above the 1169-byte v2 minimum.
    const v1Large = v1Sealer.seal(new Uint8Array(1200).fill(5), CONTEXT);
    expect(
      refusal(() =>
        both.open(
          { ciphertext: v1Large.ciphertext, keyId: both.keyId },
          CONTEXT
        )
      )
    ).toBe("corrupt");
  });

  it("reseal refuses a lying sealer during a v1 to v2 upgrade, and supports rotating v2 to v1", () => {
    const upgrading = createOpener({
      retiredSecretKeys: [v1Keys.secretKey],
      secretKey: keys.secretKey,
    });

    const v1Box = v1Sealer.seal(new Uint8Array(1200).fill(3), CONTEXT);

    const returningV1 = {
      keyId: upgrading.keyId,
      seal: (plaintext: Uint8Array, context: Context) =>
        v1Sealer.seal(plaintext, context),
    };

    const relabellingV1 = {
      keyId: upgrading.keyId,
      seal: (plaintext: Uint8Array, context: Context) => ({
        ...v1Sealer.seal(plaintext, context),
        keyId: upgrading.keyId,
      }),
    };

    expect(
      [returningV1, relabellingV1].map((custom) =>
        refusal(
          () =>
            reseal({ opener: upgrading, sealer: custom }, v1Box, CONTEXT) ?? {}
        )
      )
    ).toStrictEqual(["key_mismatch", "key_mismatch"]);

    const downgrading = createOpener({
      retiredSecretKeys: [keys.secretKey],
      secretKey: v1Keys.secretKey,
    });

    const v2Box = sealer.seal(new Uint8Array([4, 5]), CONTEXT);

    const movedToV1 = reseal(
      { opener: downgrading, sealer: v1Sealer },
      v2Box,
      CONTEXT
    );

    expect(movedToV1?.keyId).toBe(v1Sealer.keyId);
    expect(v1Opener.open(movedToV1 ?? v2Box, CONTEXT)).toStrictEqual(
      new Uint8Array([4, 5])
    );
  });

  it("createOpener refuses an invalid retired key, and encode refuses a v2 key id with a v1-sized ciphertext", () => {
    expect(
      refusal(() =>
        createOpener({
          retiredSecretKeys: [keys.publicKey],
          secretKey: keys.secretKey,
        })
      )
    ).toBe("invalid_key");
    expect(
      refusal(() =>
        encode({ ciphertext: new Uint8Array(100), keyId: sealer.keyId })
      )
    ).toBe("malformed");
  });

  it("seal, open and encode handle Uint8Array subarrays at an unaligned byte offset", () => {
    const backing = new Uint8Array(256).fill(9);
    const payload = backing.subarray(3, 19);
    payload.set([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    const sealed = sealer.seal(payload, CONTEXT);

    const padded = new Uint8Array(sealed.ciphertext.length + 7);
    padded.set(sealed.ciphertext, 3);
    const slice = padded.subarray(3, 3 + sealed.ciphertext.length);
    const shifted = { ciphertext: slice, keyId: sealed.keyId };

    expect(opener.open(shifted, CONTEXT)).toStrictEqual(
      new Uint8Array(payload)
    );
    expect(opener.open(decode(encode(shifted)), CONTEXT)).toStrictEqual(
      new Uint8Array(payload)
    );
  });

  it("createOpener and reseal read their option properties once each", () => {
    let retiredReads = 0;

    const shiftingOpenerKeys = {
      get retiredSecretKeys() {
        retiredReads += 1;

        return retiredReads === 1 ? [other.secretKey] : [];
      },
      secretKey: keys.secretKey,
    };

    const built = createOpener(shiftingOpenerKeys);

    expect(retiredReads).toBe(1);
    expect(
      built.open(
        createSealer(other.publicKey).seal(new Uint8Array([6]), CONTEXT),
        CONTEXT
      )
    ).toStrictEqual(new Uint8Array([6]));

    let openerReads = 0;
    let sealerReads = 0;

    const box = createSealer(other.publicKey).seal(
      new Uint8Array([7]),
      CONTEXT
    );

    const shiftingTools = {
      get opener() {
        openerReads += 1;

        return openerReads === 1 ? built : opener;
      },
      get sealer() {
        sealerReads += 1;

        return sealerReads === 1 ? sealer : createSealer(other.publicKey);
      },
    };

    const moved = reseal(shiftingTools, box, CONTEXT);

    expect(openerReads).toBe(1);
    expect(sealerReads).toBe(1);
    expect(moved && opener.open(moved, CONTEXT)).toStrictEqual(
      new Uint8Array([7])
    );
  });
});
