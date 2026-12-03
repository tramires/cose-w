[![npm version](https://badge.fury.io/js/cose-w.svg)](https://badge.fury.io/js/cose-w)

# cose-w

A WebAssembly implementation of CBOR Object Signing and Encryption (COSE), [RFC 9052] and [RFC 9053] for Node.js.

COSE cryptographically protects a payload with signatures, encryption or MACs, in the CBOR format.

## Features

| Area | Supported |
|------|-----------|
| **Messages** | cose-sign1, cose-sign, cose-encrypt0, cose-encrypt, cose-mac0, cose-mac - tagged or untagged, attached or detached content |
| **Signatures** | ECDSA (P-256, P-384, P-521, secp256k1), EdDSA (Ed25519, Ed448), RSA-PSS ([RFC 8230]) |
| **Encryption** | AES-GCM, AES-CCM, ChaCha20/Poly1305 |
| **MAC** | HMAC, AES-MAC |
| **Key distribution** | direct, direct+HKDF, AES key wrap, ECDH-ES/SS (+HKDF, +key wrap), RSA-OAEP ([RFC 8230]) |
| **Keys** | COSE keys and key sets |
| **Headers** | X.509 header certificates ([RFC 9360]) and counter signatures ([RFC 9338]) |

## Requirements

Node.js 24.15 or later. The asymmetric operations use the built-in `node:crypto` module.

## Usage 

```sh
npm install cose-w
```

```js
const {CoseMessage, CoseHeader, CoseKey, Alg, Kty, Crv, Bucket} = require("cose-w");

const key = new CoseKey();
key.set_kty(Kty.OKP);
key.set_crv(Crv.ED25519);
key.set_x(Buffer.from("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "hex"));
key.set_d(Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex"));

const header = new CoseHeader();
header.set_alg(Alg.EDDSA, Bucket.Protected);

const msg = CoseMessage.new_sign();
msg.set_header(header);
msg.payload = new TextEncoder().encode("This is the content.");

msg.key(key);
msg.secure_content(null);
msg.encode();

// Verify
const ver = CoseMessage.new_from_bytes(msg.bytes);
ver.init_decoder(null);
ver.key(key);
const payload = ver.decode(null, null); // throws CoseError if the signature is invalid
```

## Documentation

- [CoseMessage](docs/CoseMessage.md): encoding and decoding of every message type
- [CoseHeader](docs/CoseHeader.md): header parameters, buckets and parties
- [CoseAgent](docs/CoseAgent.md): signers, recipients and counter signers
- [CoseKey](docs/CoseKey.md) and [CoseKeySet](docs/CoseKeySet.md): keys and key sets
- [Constants](docs/Constants.md): algorithm, key type, curve and key operation identifiers
- [Examples](docs/Examples.md): every message type, counter signatures, detached and untagged messages

These objects live in WebAssembly memory, and JavaScript can't hold a reference into a nested
object. So getters of nested objects, such as `header()`, return copies, and objects passed
to `set_*` and `add_*` methods are moved into the object.

## Cryptographic backend

- Signatures, ECDH, RSA and X.509: `node:crypto` (OpenSSL).
- Symmetric encryption, MACs, key wrap and key derivation: [RustCrypto], inside the WebAssembly
  module.

ECDSA signatures from `node:crypto` are randomized: [RFC 9053] recommends deterministic ECDSA, which
[cose-rust] uses. Both are valid and verify the same way, but the same input produces different
signature bytes on each run.

## Testing

Every message type is tested both ways, encoding and decoding, against:

- The examples in [RFC 9052] and [RFC 9338].
- The [COSE Working Group test vectors] including the vectors
  meant to fail.
- Malformed input (truncated signatures, ciphertexts and wrapped keys, wrong IV lengths), which must
  return an error instead of panicking.
- The JavaScript API itself: ownership of attached objects, copies from getters, errors reaching
  JavaScript as `CoseError` and tests for the examples given in [Examples](docs/Examples.md).

The same test suites run against [cose-rust], the Rust version of this library, with identical
results apart from the randomized ECDSA signatures.

## License

This project is licensed under the [MIT License](LICENSE).

[RFC 9052]: https://www.rfc-editor.org/rfc/rfc9052/
[RFC 9053]: https://www.rfc-editor.org/rfc/rfc9053/
[RFC 9338]: https://www.rfc-editor.org/rfc/rfc9338/
[RFC 8230]: https://datatracker.ietf.org/doc/html/rfc8230
[RFC 9360]: https://www.rfc-editor.org/rfc/rfc9360.html
[COSE Working Group test vectors]: https://github.com/cose-wg/Examples
[RustCrypto]: https://github.com/RustCrypto
[cose-rust]: https://github.com/tramires/cose-rust
