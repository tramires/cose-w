import {
  sign,
  createPrivateKey,
  createPublicKey,
} from "node:crypto";
import {readFileSync, readdirSync} from "node:fs";

export const examplesDir = () => process.env.EXAMPLES_DIR;
export const readText = (path) => readFileSync(path, "utf8");
export const readBytes = (path) => new Uint8Array(readFileSync(path));
export const listJson = (dir) => readdirSync(dir, {recursive: true}).filter((f) => f.endsWith(".json")).sort();

const OKP = ["x25519", "x448"];

export function publicKey(d, curve) {
  const privateKey = createPrivateKey(OKP.includes(curve)
    ? {key: d, format: "raw-private", asymmetricKeyType: curve}
    : {key: d, format: "raw-private", asymmetricKeyType: "ec", namedCurve: curve});

  const jwk = createPublicKey(privateKey).export({format: "jwk"});
  return [jwk.x, jwk.y ?? ""];
}

export function signExternal(key, content) {
  const privateKey = createPrivateKey({
      key,
      format: "raw-private",
      asymmetricKeyType: "ed25519",
  });

  return sign(null, content, privateKey);
}
