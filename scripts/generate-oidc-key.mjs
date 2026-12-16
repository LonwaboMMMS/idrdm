import { generateKeyPairSync } from "node:crypto";

const { privateKey } = generateKeyPairSync("ec", {
  namedCurve: "prime256v1",
  publicKeyEncoding: { format: "jwk" },
  privateKeyEncoding: { format: "jwk" }
});

const jwk = {
  ...privateKey,
  kid: "rdm-2026-01",
  use: "sig",
  alg: "ES256"
};

process.stdout.write(JSON.stringify(jwk, null, 2) + "\n");
