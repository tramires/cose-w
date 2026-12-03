# Examples

Every example uses the code in [Setup](#setup).

## Contents

- [Setup](#setup)
- [Keys and key sets](#keys-and-key-sets)
- Single message types: [cose-sign1](#cose-sign1), [cose-encrypt0](#cose-encrypt0), [cose-mac0](#cose-mac0)
- Multiple signers/recipients message types: [cose-sign](#cose-sign), [cose-encrypt](#cose-encrypt), [cose-mac](#cose-mac)
- Counter signatures: [on the message](#counter-signature-on-the-message), [on a signer, signed externally](#counter-signature-on-a-signer-signed-externally)
- Other: [detached payload](#detached-payload), [detached ciphertext](#detached-ciphertext), [untagged message](#untagged-message)

## Setup

The examples use a few helper functions to stay concise.

- `hex`, `text`, `toHex` and `toText` convert between bytes and readable strings.

```js
const {CoseMessage, CoseHeader, CoseKey, CoseKeySet, CoseAgent, Alg, Kty, Crv, Bucket } = require("cose-w");

const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
const text = (s) => new TextEncoder().encode(s);
const toHex = (b) => Buffer.from(b).toString("hex");
const toText = (b) => new TextDecoder().decode(b);
```

- `getKey(kid, priv)` returns the key with the `kid` provided from one of two encoded key
  sets, the private keys (for signing and decrypting) or the public keys (for verifying and for
encrypting to a recipient).

```js
const PUBLIC_KEY_SET = hex("84a401012006215820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a02456564647361a501022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e02456563647361a50102200121582065eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d22f5024a73656e6465722d6b6579a4010320590100bc7e29d0df7e20cc9dc8d509e0f68895922af0ef452190d402c61b554334a7bf91c9a570240f994fae1b69035bcfad4f7e249eb26087c2665e7c958c967b1517413dc3f97a431691a5999b257cc6cd356bad168d929b8bae9020750e74cf60f6fd35d6bb3fc93fc28900478694f508b33e7c00e24f90edf37457fc3e8efcfd2f42306301a8205ab740515331d5c18f0c64d4a43be52fc440400f6bfc558a6e32884c2af56f29e5c52780cea7285f5c057fc0dfda232d0ada681b01495d9d0e32196633588e289e59035ff664f056189f2f10fe05827b796c326e3e748ffa7c589ed273c9c43436cddb4a6a22523ef8bcb2221615b799966f1aba5bc84b7a27cf21430100010243727361");
const PRIVATE_KEY_SET = hex("85a501012006215820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a2358209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f6002456564647361a601022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e23582057c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d302456563647361a60102200121582065eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d22f5235820aff907c99f9ad3aae6c4cdf21122bce2bd68b5283e6907154ad911840fa208cf024a73656e6465722d6b6579aa010320590100bc7e29d0df7e20cc9dc8d509e0f68895922af0ef452190d402c61b554334a7bf91c9a570240f994fae1b69035bcfad4f7e249eb26087c2665e7c958c967b1517413dc3f97a431691a5999b257cc6cd356bad168d929b8bae9020750e74cf60f6fd35d6bb3fc93fc28900478694f508b33e7c00e24f90edf37457fc3e8efcfd2f42306301a8205ab740515331d5c18f0c64d4a43be52fc440400f6bfc558a6e32884c2af56f29e5c52780cea7285f5c057fc0dfda232d0ada681b01495d9d0e32196633588e289e59035ff664f056189f2f10fe05827b796c326e3e748ffa7c589ed273c9c43436cddb4a6a22523ef8bcb2221615b799966f1aba5bc84b7a27cf2143010001225901000969ff04fcc1e1647c20402cf3f736d4cae33f264c1c6ee3252cfcc77cdef533d700570ac09a50d7646edfb1f86a13bcabcf00bd659f27813d08843597271838bc46ed4743fe741d9bc38e0bf36d406981c7b81fce54861cebfb85ad23a8b4833c1bee18c05e4e436a869636980646eecb839e4daf434c9c6dfbf3a55ce1db73e4902f89384bd6f9ecd3399fb1ed4b83f28d356c8e619f1f0dc96bbe8b75c1812ca58f360259eaeb1d17130c3c0a2715a99be49898e871f6088a29570dc2ffa0cefffa27f1f055cbaabfd8894e0cc24f176e34ebad32278a466f8a34a685acc8207d9ec1fcbbd094996dc73c6305fca31668be57b1699d0bb456cc8871bffbcd235880f331593e147fd3a3235675f0d36a06e5426f7c5e78e49b2acd3e268ba50e48ed2a52f3b4fa492d6bcf70eb3f915a716078a113652e3fa4c6d50af8606c2d2c28ecaf083b712d6cee1263c1205da03bbbfa6f5c2d8b1a96194089cacb306c844a832e2b032b5f96a7eab6cfe1107299013c8b0e9f089bbabbc504dd8bc138ba4b245880c66b5ddcab7017e14083f2854f61997f35636c86f2f92b172d2555588ee1ed899ba6b6adec0a02024b2e78a91c891256a8571e0efb3bac3f41724de036ec8fa0f93e2cfbdda59c6ff1816eb3dc938d4e45912423f3f34b7e96c39e2e4d65a3dcd6dfd2b4ef527841001272f77855b6d75d40d54bb65bd1df8538e96ec4dad60d2558801f677cfdbe49ef7b7ea1b8a33bb9d260229f20f1562d373864bea4dd9d97e5a4f2b53991624cb6d7d836ddba1cbc102e0405d0ea5cf98cfebc1e298ad20d5749859ee8b23c604053d1fe1dbf5f37c4def66d10fb349e5f49ad82ddb435719df7bd4ee5f107d5d52fa3e8ad9983b538bae72591e2c98acaa75abed1192dff74572658802ccc9f13accd9146b57755318e3bbe197fa7642090097c162e86485fc75af173e965d9c7290d1569092a83e9c2dc9bfc5ee3d490935ee4c41f75bc698c5d1b0cc059ae746b95f1dd408cf5bebc65c038d4f23153c0c7c4dadf1569c890870b5958568ecf755d8c73389df1c138353a242414f853b0e7c85a0c4d4e3f4949139d2758807b6e2406fd03bc75ea22ab94a8d242506a6bbfe36bc8132dbbce50b8425425062b697afa180f5685e90e11eb5712d2e6e2b24e2a1e7c75d5940e08301e824470ef38561be3e9d05f9fca8e6f69a028a928e85e58212e789ba577b80378d7a995fa6afea74be364661a679f82776c5905f43f7a35692986271e594e1d11f9668d0243727361a30104205820849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188024773796d6d323536");

function getKey(kid, priv) {
  const store = new CoseKeySet();
  store.bytes = priv ? PRIVATE_KEY_SET : PUBLIC_KEY_SET;
  store.decode();
  return store.get_key(kid);
}
```

## Keys and key sets

```js
// Build an ECDSA key
const key = new CoseKey();
key.set_kty(Kty.EC2);
key.set_crv(Crv.P_256);
key.set_x(hex("bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff"));
key.set_y(hex("20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e"));
key.set_d(hex("57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3"));
key.set_kid(text("ecdsa"));

// Encode the key
key.encode();

console.log(toHex(key.bytes));
// a601022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e23582057c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d302456563647361

// Decode a received key
const received = new CoseKey();
received.bytes = key.bytes;
received.decode();
console.log(toText(received.kid));
// ecdsa

// Key sets: store multiple keys together, find them by kid
const keys = new CoseKeySet();
keys.add_key(key); // add_key moves the key into the set
keys.add_key(getKey(text("eddsa"), false));
keys.add_key(getKey(text("rsa"), true));
keys.encode();
console.log(toHex(keys.bytes));
// 83a601022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e23582057c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d302456563647361a401012006215820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a02456564647361aa010320590100bc7e29d0df7e20cc9dc8d509e0f68895922af0ef452190d402c61b554334a7bf91c9a570240f994fae1b69035bcfad4f7e249eb26087c2665e7c958c967b1517413dc3f97a431691a5999b257cc6cd356bad168d929b8bae9020750e74cf60f6fd35d6bb3fc93fc28900478694f508b33e7c00e24f90edf37457fc3e8efcfd2f42306301a8205ab740515331d5c18f0c64d4a43be52fc440400f6bfc558a6e32884c2af56f29e5c52780cea7285f5c057fc0dfda232d0ada681b01495d9d0e32196633588e289e59035ff664f056189f2f10fe05827b796c326e3e748ffa7c589ed273c9c43436cddb4a6a22523ef8bcb2221615b799966f1aba5bc84b7a27cf2143010001225901000969ff04fcc1e1647c20402cf3f736d4cae33f264c1c6ee3252cfcc77cdef533d700570ac09a50d7646edfb1f86a13bcabcf00bd659f27813d08843597271838bc46ed4743fe741d9bc38e0bf36d406981c7b81fce54861cebfb85ad23a8b4833c1bee18c05e4e436a869636980646eecb839e4daf434c9c6dfbf3a55ce1db73e4902f89384bd6f9ecd3399fb1ed4b83f28d356c8e619f1f0dc96bbe8b75c1812ca58f360259eaeb1d17130c3c0a2715a99be49898e871f6088a29570dc2ffa0cefffa27f1f055cbaabfd8894e0cc24f176e34ebad32278a466f8a34a685acc8207d9ec1fcbbd094996dc73c6305fca31668be57b1699d0bb456cc8871bffbcd235880f331593e147fd3a3235675f0d36a06e5426f7c5e78e49b2acd3e268ba50e48ed2a52f3b4fa492d6bcf70eb3f915a716078a113652e3fa4c6d50af8606c2d2c28ecaf083b712d6cee1263c1205da03bbbfa6f5c2d8b1a96194089cacb306c844a832e2b032b5f96a7eab6cfe1107299013c8b0e9f089bbabbc504dd8bc138ba4b245880c66b5ddcab7017e14083f2854f61997f35636c86f2f92b172d2555588ee1ed899ba6b6adec0a02024b2e78a91c891256a8571e0efb3bac3f41724de036ec8fa0f93e2cfbdda59c6ff1816eb3dc938d4e45912423f3f34b7e96c39e2e4d65a3dcd6dfd2b4ef527841001272f77855b6d75d40d54bb65bd1df8538e96ec4dad60d2558801f677cfdbe49ef7b7ea1b8a33bb9d260229f20f1562d373864bea4dd9d97e5a4f2b53991624cb6d7d836ddba1cbc102e0405d0ea5cf98cfebc1e298ad20d5749859ee8b23c604053d1fe1dbf5f37c4def66d10fb349e5f49ad82ddb435719df7bd4ee5f107d5d52fa3e8ad9983b538bae72591e2c98acaa75abed1192dff74572658802ccc9f13accd9146b57755318e3bbe197fa7642090097c162e86485fc75af173e965d9c7290d1569092a83e9c2dc9bfc5ee3d490935ee4c41f75bc698c5d1b0cc059ae746b95f1dd408cf5bebc65c038d4f23153c0c7c4dadf1569c890870b5958568ecf755d8c73389df1c138353a242414f853b0e7c85a0c4d4e3f4949139d2758807b6e2406fd03bc75ea22ab94a8d242506a6bbfe36bc8132dbbce50b8425425062b697afa180f5685e90e11eb5712d2e6e2b24e2a1e7c75d5940e08301e824470ef38561be3e9d05f9fca8e6f69a028a928e85e58212e789ba577b80378d7a995fa6afea74be364661a679f82776c5905f43f7a35692986271e594e1d11f9668d0243727361

// Decode received key set
const store = new CoseKeySet();
store.bytes = keys.bytes;
store.decode();
const rsaKey = store.get_key(text("rsa")); // a copy of the key
const none = store.get_key(text("missing")); // undefined
```

## cose-sign1

A cose-sign1 message (single signer), signed and verified. The key goes directly on the message with
`key()`.

### Encode

```js
const msg = CoseMessage.new_sign();
msg.payload = text("This is the content.");

const header = new CoseHeader();
header.set_alg(Alg.EDDSA, Bucket.Protected);
msg.set_header(header);

msg.key(getKey(text("eddsa"), true));

msg.secure_content(null);
msg.encode();

const encoded = msg.bytes;

console.log(toHex(encoded));
// d28443a10127a054546869732069732074686520636f6e74656e742e58406354488f9f290e36cd80e23762e664a5cb03e4267c66a8cffaef7c66d89a40bf2cbb8222432a08e5ee410d8b540c6931d26fb6af673f7e2100655d8bae765c04
```

### Decode

```js
const ver = CoseMessage.new_from_bytes(encoded);
ver.init_decoder(null);

ver.key(getKey(text("eddsa"), false));

const payload = ver.decode(null, null);

console.log(toText(payload));
// This is the content.
```

## cose-encrypt0

A cose-encrypt0 message (single recipient), encrypted and decrypted. The key goes directly on the message with
`key()`.

### Encode

```js
const msg = CoseMessage.new_encrypt();
msg.payload = text("This is the content.");

const header = new CoseHeader();
header.set_alg(Alg.CHACHA20, Bucket.Protected);
header.set_iv(hex("89f52f65a1c580933b5261a7"), Bucket.Protected);
msg.set_header(header);

msg.key(getKey(text("symm256"), true));

msg.secure_content(null);
msg.encode();

const encoded = msg.bytes;
console.log(toHex(encoded));
// d08352a2011818054c89f52f65a1c580933b5261a7a0582481c32c048134989007b3b5b932811ea410eeab15bd0de5d5ac5be03c84dce8c88871d6e9
```

### Decode

```js
const ver = CoseMessage.new_from_bytes(encoded);
ver.init_decoder(null);

ver.key(getKey(text("symm256"), true));

const payload = ver.decode(null, null);

console.log(toText(payload));
// This is the content.
```

## cose-mac0

A cose-mac0 message (single recipient), MAC protected and verified. The key goes directly on the message with
`key()`.

### Encode

```js
const msg = CoseMessage.new_mac();
msg.payload = text("This is the content.");

const header = new CoseHeader();
header.set_alg(Alg.HMAC_256_64, Bucket.Protected);
msg.set_header(header);

msg.key(getKey(text("symm256"), true));

msg.secure_content(null);
msg.encode();

const encoded = msg.bytes;
console.log(toHex(encoded));
// d18443a10104a054546869732069732074686520636f6e74656e742e4811f9e357975fb849
```

### Decode

```js
const ver = CoseMessage.new_from_bytes(encoded);
ver.init_decoder(null);

ver.key(getKey(text("symm256"), true));

const payload = ver.decode(null, null);

console.log(toText(payload));
// This is the content.
```

## cose-sign

A cose-sign message with two signers with different algorithms (EdDSA and ECDSA). Each signer is
built with its own header and key, then added to the message with `add_agent`.

How many signatures a verifier must accept is up to the application: COSE (RFC 9052, section 4.1)
doesn't require all of them to be verified. This example uses the strictest policy: it walks
through every signer with `agents_len()`, finds each signer's key from its header information
(`agent_header(i)`) e.g. its `kid`, attaches the key with `agent_key` and verifies it with 
`decode(..., i)`, which throws on the first invalid signature.

The verifier can also find a specific signer by `kid` with `agent_indices` and decode that specific
agent.

The ECDSA signature is randomized, so the encoded bytes differ on every run.

### Encode

```js
const kid1 = text("eddsa");
const kid2 = text("ecdsa");

const msg = CoseMessage.new_sign();
msg.payload = text("This is the content.");

// First signer
let signer = new CoseAgent();

let header = new CoseHeader();
header.set_alg(Alg.EDDSA, Bucket.Protected);
header.set_kid(kid1, Bucket.Unprotected);
signer.set_header(header);

signer.key(getKey(kid1, true));

// Add first signer to the message
msg.add_agent(signer);

// Second signer
signer = new CoseAgent();

header = new CoseHeader();
header.set_alg(Alg.ES256, Bucket.Protected);
header.set_kid(kid2, Bucket.Unprotected);
signer.set_header(header);

signer.key(getKey(kid2, true));

// Add second signer to the message
msg.add_agent(signer);

msg.secure_content(null);
msg.encode();

const encoded = msg.bytes;
console.log(toHex(encoded));
// d8628440a054546869732069732074686520636f6e74656e742e828343a10127a104456564647361584081d92439ecaf31f11f611054346d50b5fbd4e5cfe00c1c237cf673fa3948678b378eacd5eecf6f680980f818a8ecc57a8b4c733ec2fd8d03ae3ba04a02ea4a068343a10126a104456563647361584043c37b947f3dab44fcb366f4d0ceced850c09977a67e13308210f098e830deee89e12c8c23fc08cb4c276055814f99a278c85c0ec3458b80cd3f952636e0797a
```

### Decode

```js
const ver = CoseMessage.new_from_bytes(encoded);
ver.init_decoder(null);

// loop through every signer in the message; decode throws on the first invalid signature
for (let i = 0; i < ver.agents_len(); i++) {
    // Get signer key
    const kid = ver.agent_header(i).kid;
    const key = getKey(kid, false);
    ver.agent_key(i, key);

    // Verify signature
    ver.decode(null, i);
}

console.log(toText(ver.payload));
// This is the content.

```

## cose-encrypt

A cose-encrypt message with one recipient built with its own header and key, then added to the
message with `add_agent`. The recipient uses ECDH-ES + A128KW: ECDH derives a key that wraps a
random content key, and the content is encrypted with that content key using A128GCM.

To decrypt the message, a receiver finds its own recipient entry as in cose-sign: by 
its `kid` using `agent_indices`, or by walking through each recipient
inspecting each header, `agent_header`, to find the matching one. The receiver then attaches its
key with `agent_key`, and decrypts the message with `decode(..., i)`.

The content key is random, so the encoded bytes differ on every run.

### Encode

```js
const kid = text("ecdsa");
const ephKid = text("sender-key");

const msg = CoseMessage.new_encrypt();
msg.payload = text("This is the content.");

let header = new CoseHeader();
header.set_alg(Alg.A128GCM, Bucket.Protected);
header.set_iv(hex("89f52f65a1c580933b5261a7"), Bucket.Protected);
msg.set_header(header);

// Prepare recipient
const recipient = new CoseAgent();
header = new CoseHeader();
header.set_alg(Alg.ECDH_ES_A128KW, Bucket.Protected);
header.set_kid(kid, Bucket.Unprotected);

// Add sender ephemeral key for ECDH
const ephKey = getKey(ephKid, true);
header.set_ephemeral_key(ephKey, Bucket.Protected);
recipient.set_header(header);

// Add recipient key
const key = getKey(kid, false);
recipient.key(key);

// Add recipient to the message
msg.add_agent(recipient);

msg.secure_content(null);
msg.encode();

const encoded = msg.bytes;
console.log(toHex(encoded));
// d8608451a20101054c89f52f65a1c580933b5261a7a05824bbd18888f1129b13b5997534d7ec4aa968149a29e81391782155f3010cd0e5f9017168be8183582fa201381c20a40102200121582065eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d22f5a104456563647361581877df681a825ef5f578904703b4652ca104e1bf8cfd8d6b0b
```

### Decode

```js
const kid = text("ecdsa");

const ver = CoseMessage.new_from_bytes(encoded);
ver.init_decoder(null);

// Get recipient index
const i = ver.agent_indices(kid)[0];

// Add recipient key
const key = getKey(kid, true);
ver.agent_key(i, key);

// Decrypt the recipient message
const payload = ver.decode(null, i);
console.log(toText(payload));
// This is the content.
```

## cose-mac

A cose-mac message with two recipients and different key distribution methods. The content is MACed
once with a random key, and each recipient entry wraps that key for its receiver, the first with 
ECDH-SS + A128KW and the second with RSA OAEP.

The first recipient sends only the sender's static key ID, not the key itself, so the receiver must
supply the sender's static public key before decoding: it reads the recipient's header with 
`agent_header(i)`, sets the key with `set_ecdh_key`, and writes the header back with
`agent_set_header(i, header)`.

The second recipient decoding process is similar to [cose-encrypt](#cose-encrypt): find the
recipient entry, attach the key and verify the MAC.

The MAC key is random, so the encoded bytes differ on every run.

### Encode

```js
const kid1 = text("ecdsa");
const kid2 = text("rsa");
const staticKid = text("sender-key");
const msg = CoseMessage.new_mac();
msg.payload = text("This is the content.");

let header = new CoseHeader();
header.set_alg(Alg.AES_MAC_128_64, Bucket.Protected);
msg.set_header(header);

// First recipient
let recipient = new CoseAgent();
header = new CoseHeader();
header.set_alg(Alg.ECDH_SS_A128KW, Bucket.Protected);
header.set_kid(kid1, Bucket.Unprotected);

// Set sender static Key ID
const staticKey = getKey(staticKid, true);
header.set_static_key_id(staticKid, staticKey, Bucket.Protected);
recipient.set_header(header);

// First recipient key
let key = getKey(kid1, false);
recipient.key(key);

// Add first recipient to the message
msg.add_agent(recipient);

// Second recipient
recipient = new CoseAgent();

header = new CoseHeader();
header.set_alg(Alg.RSA_OAEP_256, Bucket.Protected);
header.set_kid(kid2, Bucket.Unprotected);
recipient.set_header(header);

// Second recipient key
key = getKey(kid2, false);
recipient.key(key);

// Add second recipient to the message
msg.add_agent(recipient);

msg.secure_content(null);
msg.encode();

const encoded = msg.bytes;
console.log(toHex(encoded));
// d8618543a1010ea054546869732069732074686520636f6e74656e742e4885c3d460d4dac434828350a201381f224a73656e6465722d6b6579a10445656364736158182c0a3e2e6b9a058daed238253adaf92d3bf1a72fbe2ca1818344a1013828a104437273615901008e8c2c0415a627f248b095003253a7cf09790e7a2e7617bb6c75b5dfe2a41d45228c9effb2cb14ffdafc95bde80bcb8eb9dd794537378fc531a9e1ff95e270deee981bec9200e4ba301880fdbec508c2b1e634c91e761c16eedbceac52227fbba4d2acf9f0b0912333250c910ad02afdd14f855cc639d711f91f95b49dcfdced81f4ee9b0b5d5d51cab75e462461a5e35606e53fa74b528c5c40bc4d8563cebefcf54a876291e2339113879ed2fa5e13f17628f3df52a25876cf457242c4bae48f10ebd0c863c6c5371d466587215a05228b85e3bc2d490999c480cabe282a473043a59b41c8d9f7c13746da29dc2a7a9f3ede837a08ae61623e882482a2701c
```

### Decode

```js
const kid1 = text("ecdsa");
const kid2 = text("rsa");

const ver = CoseMessage.new_from_bytes(encoded);
ver.init_decoder(null);

let key = getKey(kid1, true);

// Get first recipient and add key
let i = ver.agent_indices(key.kid)[0];
ver.agent_key(i, key);

// Get first recipient header
let header = ver.agent_header(i);

// Check if static kid
if (header.static_kid) {
    // Add the ECDH sender static key and update the header
    let key = getKey(header.static_kid, false);
    header.set_ecdh_key(key);
    ver.agent_set_header(i, header);
}

let payload = ver.decode(null, i);
console.log(toText(payload));
// This is the content.


// Get second recipient and add key
i = ver.agent_indices(kid2)[0];
key = getKey(kid2, true);
ver.agent_key(i, key);

payload = ver.decode(null, i);
console.log(toText(payload));
// This is the content.
```

## Counter signature on the message

A counter signature ([RFC 9338]) is a signature over an already secured message, signer or
recipient. It is added after `secure_content` with `sign_counter`.

Counter signatures are found and verified like the signers of a cose-sign message. On the header
(`header()`), `counters_len()` and `counter_header(c)` walk through them and read any of their
parameters to identify them, `counter_indices(kid)` finds them by `kid`, and 
`verify_counter(c, key, external_aad)` on the message verifies one. For counter signatures on a
signer or recipient, the same steps go through `agent_header(i)` and the `agent_` methods, as
counter signatures are part of the unprotected header of the layer they sign.

### Encode

```js
const kid = text("eddsa");
const msg = CoseMessage.new_sign();
msg.payload = text("This is the content.");

let header = new CoseHeader();
header.set_alg(Alg.EDDSA, Bucket.Protected);
msg.set_header(header);

let key = getKey(kid, true);
msg.key(key);

// Secure content first
msg.secure_content(null);

// Prepare counter signer
const counter = CoseAgent.new_counter_sig();
header = new CoseHeader();
header.set_alg(Alg.EDDSA, Bucket.Protected);
header.set_kid(kid, Bucket.Unprotected);
counter.set_header(header);

counter.key(key);

// Counter sign and attach the counter signature to the message
msg.sign_counter(counter);
msg.encode();

const encoded = msg.bytes;
console.log(toHex(encoded));
// d28443a10127a10b8343a10127a10445656464736158403fda1ff20b992a9428798a20991bd37114d5ea7ddc12eac1e48faa3b14271a78527cf79b12ef7934cbcf8d06d5a84d5343235cf4ad1be0aa844644c7acb7100b54546869732069732074686520636f6e74656e742e58406354488f9f290e36cd80e23762e664a5cb03e4267c66a8cffaef7c66d89a40bf2cbb8222432a08e5ee410d8b540c6931d26fb6af673f7e2100655d8bae765c04
```

### Decode

```js
const kid = text("eddsa");

const ver = CoseMessage.new_from_bytes(encoded);
ver.init_decoder(null);

// Get the message header
const header = ver.header();

// Get counter index by kid
const i = header.counter_indices(kid)[0];

// Verify the counter signature with the key
const key = getKey(kid, false);
ver.verify_counter(i, key, null);
```

## Counter signature on a signer, signed externally

A counter signature on one of the signers, that in this example is produced externally (an HSM, a
remote signing service, timestamping service). `agent_counter_to_sign` returns the bytes to sign:
the external signature is added to the counter signer with `add_signature`, which is then attached
with `agent_add_counter_sig`. To verify externally, `agent_counter_to_verify` returns the bytes to
verify, and `counter_signature` on the signer's header returns the signature.

### Encode

```js
const kid = text("eddsa");

const msg = CoseMessage.new_sign();
msg.payload = text("This is the content.");

// Prepare signer
const agent = new CoseAgent();
let header = new CoseHeader();
header.set_alg(Alg.EDDSA, Bucket.Protected);
header.set_kid(kid, Bucket.Unprotected);
agent.set_header(header);

const key = getKey(kid, true);
agent.key(key);

// Add signer to the message
msg.add_agent(agent);

// Secure content first
msg.secure_content(null);

// Prepare counter signer
const counter = CoseAgent.new_counter_sig();
header = new CoseHeader();
header.set_alg(Alg.EDDSA, Bucket.Protected);
header.set_kid(kid, Bucket.Unprotected);
counter.set_header(header);

// Get the content to be signed externally by the counter signer
const tbs = msg.agent_counter_to_sign(0, counter, null);

// Sign externally
const signature = signExternal(key.d, tbs);

// Add the signature to the counter signer
counter.add_signature(signature);

// Add the counter signer to the first signer of the message
msg.agent_add_counter_sig(0, counter);

msg.encode();

const encoded = msg.bytes;
console.log(toHex(encoded));
// d8628440a054546869732069732074686520636f6e74656e742e818343a10127a2044565646473610b8343a10127a104456564647361584023c8738fd9acbe7a04ed6b1541855021c222157313f7ff336354297f998c55004b557bac2cf6f0c032c6fe37677257dcb393a13fa73391808bfb9072e6e68406584081d92439ecaf31f11f611054346d50b5fbd4e5cfe00c1c237cf673fa3948678b378eacd5eecf6f680980f818a8ecc57a8b4c733ec2fd8d03ae3ba04a02ea4a06
```

### Decode

```js
const kid = text("eddsa");

const ver = CoseMessage.new_from_bytes(encoded);
ver.init_decoder(null);

let i = ver.agent_indices(kid)[0];
let c = ver.agent_header(i).counter_indices(kid)[0];
// Get the content to be verified by the counter signer externally
const tbv = ver.agent_counter_to_verify(i, c, null);

// Get the counter signer signature to verify externally
const sig = ver.agent_header(i).counter_signature(c);

// Verify externally
console.log(verifyExternal(getKey(text("eddsa"), false).x, tbv, sig));
// true
```

## Other

### Detached payload

The payload is sent separately from the message (for example, a large file stored elsewhere), the
message carries then carries `null` in its place, with the signature still covering it.
`encode_detached` returns the payload, and the receiver must pass it to `init_decoder`.

```js
const msg = CoseMessage.new_sign();
msg.payload = text("This is the content.");

const header = new CoseHeader();
header.set_alg(Alg.EDDSA, Bucket.Protected);
msg.set_header(header);

const key = getKey(text("eddsa"), true);
msg.key(key);

msg.secure_content(null);

// Encode the final message with the payload detached to be transported separately
const detached = msg.encode_detached();
console.log(toText(detached));
// This is the content.

const encoded = msg.bytes;
console.log(toHex(encoded));
// d28443a10127a0f658406354488f9f290e36cd80e23762e664a5cb03e4267c66a8cffaef7c66d89a40bf2cbb8222432a08e5ee410d8b540c6931d26fb6af673f7e2100655d8bae765c04

// Verify
const ver = CoseMessage.new_from_bytes(encoded);

// Provide the detached payload
ver.init_decoder(detached);

ver.key(getKey(text("eddsa"), false));

const payload = ver.decode(null, null);
console.log(toText(payload));
// This is the content.
```

### Detached ciphertext

The same for encrypted messages: the ciphertext travels separately, and the receiver passes it to
`init_decoder` to decrypt.

```js
const msg = CoseMessage.new_encrypt();
msg.payload = text("This is the content.");

const header = new CoseHeader();
header.set_alg(Alg.CHACHA20, Bucket.Protected);
header.set_iv(hex("89f52f65a1c580933b5261a7"), Bucket.Protected);
msg.set_header(header);

const key = getKey(text("symm256"), true);
msg.key(key);

msg.secure_content(null);

// Encode the final message with the ciphertext detached to be transported separately
const ciphertext = msg.encode_detached();
console.log(toHex(ciphertext));
// 81c32c048134989007b3b5b932811ea410eeab15bd0de5d5ac5be03c84dce8c88871d6e9

const encoded = msg.bytes;
console.log(toHex(encoded));
// d08352a2011818054c89f52f65a1c580933b5261a7a0f6

// Decrypt
const ver = CoseMessage.new_from_bytes(encoded);

// Provide the detached ciphertext
ver.init_decoder(ciphertext);
ver.key(key);

const payload = ver.decode(null, null);
console.log(toText(payload));
// This is the content.
```

### Untagged message

For protocols where the message type is known from context, the CBOR tag can be left out:
`untagged_bytes` returns the message without it. Decoding then needs the type's own constructor
(`CoseMessage.new_sign()` in this example), since `new_from_bytes` uses the tag to identify the
message type.

```js
const msg = CoseMessage.new_sign();
msg.payload = text("This is the content.");

const header = new CoseHeader();
header.set_alg(Alg.EDDSA, Bucket.Protected);
msg.set_header(header);

const key = getKey(text("eddsa"), true);
msg.key(key);

msg.secure_content(null);
msg.encode();

// Get the untagged message
const untagged = msg.untagged_bytes();
console.log(toHex(untagged));
// 8443a10127a054546869732069732074686520636f6e74656e742e58406354488f9f290e36cd80e23762e664a5cb03e4267c66a8cffaef7c66d89a40bf2cbb8222432a08e5ee410d8b540c6931d26fb6af673f7e2100655d8bae765c04

// Verify
const ver = CoseMessage.new_sign(); // type is known from context, not from tag
ver.bytes = untagged;
ver.init_decoder(null);
ver.key(getKey(text("eddsa"), false));
console.log(toText(ver.decode(null, null)));
// This is the content.
```

[RFC 9338]: https://www.rfc-editor.org/rfc/rfc9338
