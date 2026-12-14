import {
  createOpener,
  createSealer,
  decode,
  encode,
  generateKeys,
  reseal,
} from "../dist/index.js";

// Run by CI on Node.js, Bun and Deno against the built package: a value is
// sealed, written as text, moved to a new key and opened, with nothing but
// the runtime's own globals.
const old = generateKeys();
const next = generateKeys();
const context = ["user", "1", "api-token"];

const stored = encode(
  createSealer(old.publicKey).seal(new TextEncoder().encode("secret"), context)
);

const opener = createOpener({
  retiredSecretKeys: [old.secretKey],
  secretKey: next.secretKey,
});

const moved = reseal(
  { opener, sealer: createSealer(opener.publicKey) },
  decode(stored),
  context
);

const opened = new TextDecoder().decode(
  createOpener({ secretKey: next.secretKey }).open(moved, context)
);

if (opened !== "secret") {
  throw new Error("The value didn't come back");
}

// Legacy v1 values also open and move onto a v2 key during rotation.
const v1Box = decode(
  "sb1.ddf8df3f8ebe4091.oB0OU52zEzjsI-iRS8_kr0YgHlleCymYmpRM9Fq6fHaJic_V89vT9BPuW5T--wOqnj3Gwi-Ts_3zFdK130JBwquHnJvoV9RAcqkB3NKk6h0JW6joEO2JTT14ed-CqBVjd5cGcEo3T_hl4HzCTA"
);

const upgrading = createOpener({
  retiredSecretKeys: ["PZTupJxYCu+BaTV2K+BJVZ1tFEDe3hLmoSXxhB//jm8="],
  secretKey: next.secretKey,
});

const upgraded = reseal(
  { opener: upgrading, sealer: createSealer(upgrading.publicKey) },
  v1Box,
  ["user", "42", "api-token"]
);

const legacyOpened = new TextDecoder().decode(
  createOpener({ secretKey: next.secretKey }).open(upgraded, [
    "user",
    "42",
    "api-token",
  ])
);

if (legacyOpened !== "correct horse battery staple") {
  throw new Error("The legacy v1 value didn't migrate to v2");
}

console.log("sealed, migrated from v1, moved to a new key and opened");
