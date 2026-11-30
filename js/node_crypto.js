import {
  createPrivateKey,
  createPublicKey,
  publicEncrypt,
  createHash,
  createECDH,
  privateDecrypt,
  sign,
  verify,
  diffieHellman,
  constants,
  X509Certificate
} from "node:crypto";

function attempt(step, f) {
  try {
    return f();
  } catch (e) {
    throw new Error(`${step}: ${e?.message ?? e}`, {cause: e});
  }
}

export function ecdsaSign(key, content, digest, crv) {
  const privateKey = attempt("invalid ECDSA private key", () => createPrivateKey({
      key,
      format: "raw-private",
      asymmetricKeyType: "ec",
      namedCurve: crv,
  }));

  return attempt("ECDSA sign failed", () => sign(
    digest,
    content,
    { key: privateKey, dsaEncoding: "ieee-p1363"}
  ))
}

export function ecdsaVerify(key, content, signature, digest, crv) {
  const publicKey = attempt("invalid ECDSA public key", () => createPublicKey({
      key,
      format: "raw-public",
      asymmetricKeyType: "ec",
      namedCurve: crv,
    }));

  return attempt("ECDSA verify failed", () => verify(
    digest, content, {
      key: publicKey,
      dsaEncoding: "ieee-p1363",
    }, signature));
}


export function eddsaSign(key, content, crv) {
  const privateKey = attempt("invalid EDDSA private key", () => createPrivateKey({
      key,
      format: "raw-private",
      asymmetricKeyType: crv,
  }));

  return attempt("EDDSA sign failed", () => sign(null, content, privateKey));
}

export function eddsaVerify(key, content, signature, crv) {
  const publicKey = attempt("invalid EDDSA public key", () => createPublicKey({
      key,
      format: "raw-public",
      asymmetricKeyType: crv,
  }));

  return attempt("EDDSA verify failed", () => verify(null, content, publicKey, signature));
}

export function rsaPssSign(key, content, digest) {
  const privateKey = attempt("invalid RSA private key", () => createPrivateKey({
    key,
    format: "der",
    type: "pkcs1"
  }));

  return attempt("RSA-PSS sign failed", () => sign(
    digest, content, {
      key: privateKey,
      padding: constants.RSA_PKCS1_PSS_PADDING,
      saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
  }));
}

export function rsaPssVerify(key, content, signature, digest) {
  const publicKey = attempt("invalid RSA public key", () => createPublicKey({
    key,
    format: "der",
    type: "pkcs1"
  }));

  return attempt("RSA-PSS verify failed", () => verify(
    digest, 
    content, {
      key: publicKey,
      padding: constants.RSA_PKCS1_PSS_PADDING,
      saltLength: constants.RSA_PSS_SALTLEN_DIGEST
    }, 
    signature
  ));
}

export function rsaOaepEnc(key, cek, digest) {
  const publicKey = attempt("invalid RSA public key", () => createPublicKey({
    key,
    format: "der",
    type: "pkcs1"
  }));

  return attempt("RSA-OAEP encrypt failed", () => publicEncrypt(
    {
      key: publicKey,
      padding: constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: digest
    },
    cek
  ));
}

export function rsaOaepDec(key, cek, digest) {
  const privateKey = attempt("invalid RSA private key", () => createPrivateKey({
    key,
    format: "der",
    type: "pkcs1"
  }));

  return attempt("RSA-OAEP decrypt failed", () => privateDecrypt(
    {
      key: privateKey,
      padding: constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: digest
    },
    cek
  ));
}

const OKP = ["x25519", "x448"];
const rawKey = (key, format, crv) => OKP.includes(crv)
  ? {key, format, asymmetricKeyType: crv }
  : {key, format, asymmetricKeyType: "ec", namedCurve: crv };

export function ecdhDerive(key_rec, crv_rec, key_send, crv_send) {
  const publicKey = attempt("invalid public ECDH key", () => crv_rec == null 
    ? new X509Certificate(key_rec).publicKey
    : createPublicKey(rawKey(key_rec, "raw-public", crv_rec)));

  const privateKey = attempt("invalid private ECDH key", () => crv_send == null 
    ? createPrivateKey({ key: key_send, format: "der", type: "pkcs8" })
    : createPrivateKey(rawKey(key_send, "raw-private", crv_send)));

  return attempt("ECDH failed", () => diffieHellman({privateKey, publicKey}));
}


const withinValidity = (c, now) => c.validFromDate <= now && now <= c.validToDate;

export function verifyChain(cert, issuer) {
  const c = attempt("invalid certificate", () => new X509Certificate(cert));
  const i = attempt("invalid issuer certificate", () => new X509Certificate(issuer));
  const now = new Date();
  return c.checkIssued(i) && i.ca && c.verify(i.publicKey) 
    && withinValidity(c, now) && withinValidity(i, now);
}
