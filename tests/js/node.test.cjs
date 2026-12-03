const test = require("node:test");
const assert = require("node:assert/strict");
const {CoseMessage, CoseHeader, CoseKey, CoseKeySet, CoseAgent, Alg, Kty, Crv, Bucket } = require("../../pkg/cose.js");
const {
  sign,
  verify,
  createPrivateKey,
  createPublicKey,
} = require("node:crypto");

test("attaching moves the object; reading gives a copy", () => {
  const msg = CoseMessage.new_sign();
  const h = eddsaHeader();
  msg.set_header(h);
  assert.throws(() => h.alg);

  const copy = msg.header();
  copy.set_kid(hex("01"), Bucket.Unprotected);
  assert.deepEqual(msg.header().kid, hex("00"));
});

test("sign w/ signer and counter", () => {
  const msg = CoseMessage.new_sign();
  msg.payload = text("This is the content.");

  const signer = new CoseAgent();
  signer.set_header(eddsaHeader());
  signer.key(eddsaKey(true));

  msg.add_agent(signer);
  msg.secure_content(null);

  const counter = CoseAgent.new_counter_sig();
  counter.set_header(eddsaHeader());
  counter.key(eddsaKey(true));
  msg.agent_sign_counter(0, counter, null);

  msg.encode();

  const dec = CoseMessage.new_from_bytes(msg.bytes);
  dec.init_decoder(null);
  const i = dec.agent_indices(hex("00"))[0];

  dec.agent_verify_counter(i, 0, eddsaKey(), null);
  dec.agent_key(i, eddsaKey());
  dec.decode(null, i);
});


test("errors as CoseError with field", () => {
  const msg = CoseMessage.new_sign();
  msg.payload = hex("00");
  msg.set_header(new CoseHeader());
  msg.key(eddsaKey(true));
  assert.throws(() => msg.secure_content(null), (e) => {
    assert.equal(e.name, "CoseError");
    assert.equal(e.field, "Alg");
    return true;
  });
});

test("certificates cross as Uint8Array[]", () => {
  const h = new CoseHeader();
  const certs = [hex("00"), hex("01")];
  h.set_x5chain(certs, Bucket.Unprotected);
  assert.deepEqual(h.x5chain, certs);
});

test("README example", () => {
  const key = new CoseKey();
  key.set_kty(Kty.OKP);
  key.set_crv(Crv.ED25519);
  key.set_x(hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
  key.set_d(hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));

  const header = new CoseHeader();
  header.set_alg(Alg.EDDSA, Bucket.Protected);

  const msg = CoseMessage.new_sign();
  msg.set_header(header);
  msg.payload = text("This is the content.");

  msg.key(key);
  msg.secure_content(null);
  msg.encode();

  assert.deepEqual(msg.bytes, hex("d28443a10127a054546869732069732074686520636f6e74656e742e58406354488f9f290e36cd80e23762e664a5cb03e4267c66a8cffaef7c66d89a40bf2cbb8222432a08e5ee410d8b540c6931d26fb6af673f7e2100655d8bae765c04"));

  const ver = CoseMessage.new_from_bytes(msg.bytes);
  ver.init_decoder(null);
  ver.key(key);
  const payload = ver.decode(null, null);
  assert.deepEqual(payload, text("This is the content."));
});

test("cose-sign1 example", () => {
  const msg = CoseMessage.new_sign();
  msg.payload = text("This is the content.");

  const header = new CoseHeader();
  header.set_alg(Alg.EDDSA, Bucket.Protected);
  msg.set_header(header);

  let key = eddsaKey(true);
  msg.key(key);

  msg.secure_content(null);
  msg.encode();

  let encoded = msg.bytes;
  assert.deepEqual(encoded, hex("d28443a10127a054546869732069732074686520636f6e74656e742e58406354488f9f290e36cd80e23762e664a5cb03e4267c66a8cffaef7c66d89a40bf2cbb8222432a08e5ee410d8b540c6931d26fb6af673f7e2100655d8bae765c04"));

  // Verify message
  const ver = CoseMessage.new_from_bytes(encoded);
  ver.init_decoder(null);

  key = eddsaKey(false);
  ver.key(key);

  const payload = ver.decode(null, null);
  assert.deepEqual(payload, text("This is the content."));
});

test("cose-encrypt0 example", () => {
  const msg = CoseMessage.new_encrypt();
  msg.payload = text("This is the content.");

  const header = new CoseHeader();
  header.set_alg(Alg.CHACHA20, Bucket.Protected);
  header.set_iv(hex("89f52f65a1c580933b5261a7"), Bucket.Protected);
  msg.set_header(header);

  let key = symm256Key();
  msg.key(key);

  msg.secure_content(null);
  msg.encode();

  let encoded = msg.bytes;
  assert.deepEqual(encoded, hex("d08352a2011818054c89f52f65a1c580933b5261a7a0582481c32c048134989007b3b5b932811ea410eeab15bd0de5d5ac5be03c84dce8c88871d6e9"));

  // Decrypt message
  const ver = CoseMessage.new_from_bytes(encoded);
  ver.init_decoder(null);

  ver.key(key);

  const payload = ver.decode(null, null);
  assert.deepEqual(payload, text("This is the content."));
});

test("cose-sign (2 signers) encode example", () => {
  let key = eddsaKey(true);

  const msg = CoseMessage.new_sign();
  msg.payload = text("This is the content.");

  // First signer
  let signer = new CoseAgent();

  let header = new CoseHeader();
  header.set_alg(Alg.EDDSA, Bucket.Protected);
  header.set_kid(key.kid, Bucket.Unprotected);
  signer.set_header(header);

  signer.key(key);

  // Add first signer to the message
  msg.add_agent(signer);

  key = ecdsaKey(true);

  // Second signer
  signer = new CoseAgent();

  header = new CoseHeader();
  header.set_alg(Alg.ES256, Bucket.Protected);
  header.set_kid(key.kid, Bucket.Unprotected);
  signer.set_header(header);

  signer.key(key);

  // Add second signer to the message
  msg.add_agent(signer);

  msg.secure_content(null);
  msg.encode();

  const encoded = msg.bytes;

  assert.equal(encoded.length, hex("d8628440a054546869732069732074686520636f6e74656e742e828343a10127a104456564647361584081d92439ecaf31f11f611054346d50b5fbd4e5cfe00c1c237cf673fa3948678b378eacd5eecf6f680980f818a8ecc57a8b4c733ec2fd8d03ae3ba04a02ea4a068343a10126a104456563647361584043c37b947f3dab44fcb366f4d0ceced850c09977a67e13308210f098e830deee89e12c8c23fc08cb4c276055814f99a278c85c0ec3458b80cd3f952636e0797a").length);
});

test("cose-sign (2 signers) decode example", () => {
  const encoded = hex("d8628440a054546869732069732074686520636f6e74656e742e828343a10127a104456564647361584081d92439ecaf31f11f611054346d50b5fbd4e5cfe00c1c237cf673fa3948678b378eacd5eecf6f680980f818a8ecc57a8b4c733ec2fd8d03ae3ba04a02ea4a068343a10126a104456563647361584043c37b947f3dab44fcb366f4d0ceced850c09977a67e13308210f098e830deee89e12c8c23fc08cb4c276055814f99a278c85c0ec3458b80cd3f952636e0797a");

  const ver = CoseMessage.new_from_bytes(encoded);
  ver.init_decoder(null);

  let key = eddsaKey(false);

  // Get first signer index by kid
  let i = ver.agent_indices(key.kid)[0];

  // Add first signer key
  ver.agent_key(i, key);

  // Verify and decode message for first signer
  let payload = ver.decode(null, i);
  assert.deepEqual(payload, text("This is the content."));

  key = ecdsaKey(false);

  // Get second signer index by kid
  i = ver.agent_indices(key.kid)[0];

  // Add second signer key
  ver.agent_key(i, key);

  // Verify and decode message for second signer
  payload = ver.decode(null, i);
  assert.deepEqual(payload, text("This is the content."));
});

test("cose-encrypt w/ ECDH encode example", () => {
  const msg = CoseMessage.new_encrypt();
  msg.payload = text("This is the content.");

  let header = new CoseHeader();
  header.set_alg(Alg.A128GCM, Bucket.Protected);
  header.set_iv(hex("89f52f65a1c580933b5261a7"), Bucket.Protected);
  msg.set_header(header);

  const key = ecdsaKey(false);

  // Prepare recipient
  const recipient = new CoseAgent();
  header = new CoseHeader();
  header.set_alg(Alg.ECDH_ES_A128KW, Bucket.Protected);
  header.set_kid(key.kid, Bucket.Unprotected);

  // Add sender ephemeral key for ECDH
  const ephemeralKey = senderKey(true);
  header.set_ephemeral_key(ephemeralKey, Bucket.Protected);
  recipient.set_header(header);

  // Add recipient key
  recipient.key(key);

  // Add recipient to the message
  msg.add_agent(recipient);

  msg.secure_content(null);
  msg.encode();

  const encoded = msg.bytes;
  assert.equal(encoded.length, hex("d8608451a20101054c89f52f65a1c580933b5261a7a05824bb2f923a8239d8f90d787fd82945c62dc59b46ebc73bb87c3c425764e0479e2dc2b7340e8183582fa201381c20a40102200121582065eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d22f5a1044565636473615818eb7c5945fa5eb039f402545e27f6e5c64594c3da899276d8").length);
});

test("cose-encrypt w/ ECDH decode example", () => {
  const encoded = hex("d8608451a20101054c89f52f65a1c580933b5261a7a05824bb2f923a8239d8f90d787fd82945c62dc59b46ebc73bb87c3c425764e0479e2dc2b7340e8183582fa201381c20a40102200121582065eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d22f5a1044565636473615818eb7c5945fa5eb039f402545e27f6e5c64594c3da899276d8");

  const ver = CoseMessage.new_from_bytes(encoded);
  ver.init_decoder(null);

  const key = ecdsaKey(true);

  // Get recipient index
  const i = ver.agent_indices(key.kid)[0];

  // Add recipient key
  ver.agent_key(i, key);

  // Decrypt the recipient message
  const payload = ver.decode(null, i);
  assert.deepEqual(payload, text("This is the content."));
});

test("mac0 example", () => {
  const msg = CoseMessage.new_mac();
  msg.payload = text("This is the content.");

  const header = new CoseHeader();
  header.set_alg(Alg.HMAC_256_64, Bucket.Protected);
  msg.set_header(header);

  const key = symm256Key();
  msg.key(key);

  msg.secure_content(null);
  msg.encode();

  assert.deepEqual(msg.bytes, hex("d18443a10104a054546869732069732074686520636f6e74656e742e4811f9e357975fb849"));

  // Verify message
  const ver = CoseMessage.new_from_bytes(msg.bytes);
  ver.init_decoder(null);

  ver.key(key);

  const payload = ver.decode(null, null);
  assert.deepEqual(payload, text("This is the content."));
});

test("cose-mac (2 recipient) w/ ECDH and RSA OAEP encode example", () => {
  const msg = CoseMessage.new_mac();
  msg.payload = text("This is the content.");

  let header = new CoseHeader();
  header.set_alg(Alg.AES_MAC_128_64, Bucket.Protected);
  msg.set_header(header);

  let key = ecdsaKey(false);

  // First recipient
  let recipient = new CoseAgent();
  header = new CoseHeader();
  header.set_alg(Alg.ECDH_SS_A128KW, Bucket.Protected);
  header.set_kid(key.kid, Bucket.Unprotected);

  // Set sender static Key ID
  const static_key = senderKey(true);
  header.set_static_key_id(static_key.kid, static_key, Bucket.Protected);
  recipient.set_header(header);

  // First recipient key
  recipient.key(key);

  // Add first recipient to the message
  msg.add_agent(recipient);

  key = rsaKey();

  // Second recipient
  recipient = new CoseAgent();

  header = new CoseHeader();
  header.set_alg(Alg.RSA_OAEP_256, Bucket.Protected);
  header.set_kid(key.kid, Bucket.Unprotected);
  recipient.set_header(header);
  
  // Second recipient key
  recipient.key(key);
  
  // Add Second recipient to the message 
  msg.add_agent(recipient);

  msg.secure_content(null);
  msg.encode();

  const encoded = msg.bytes;
  assert.equal(encoded.length, hex("d8618543a1010ea054546869732069732074686520636f6e74656e742e483836c7df315fb93c828350a201381f224a73656e6465722d6b6579a1044565636473615818620d8754d825949442bbdbeef7ef162bbf8da6a21c8e6e018344a1013828a10443727361590100a445323f42e1204b5be3929eddbb0f7b1daee81846fe41c845711af56e24f229fafdf8f0772d77b249f85896c09ecd71a94dd9410a153596c04d3f2ff860df2e6d2f1465e512a0a362286102688c6971db1900936a9f2b0cfdaa2314eb4457c33f0af7932c040102d037eeeae01edcaa6529eb25cdcb857e5975fbc805ac5aaa86f76faaeb44bb6fb71d2463b5229babff01a669fecebc17e40dde57844b44644cac4d410ad733d5d8fd512b73daddedc50f392d111d752f2277342dd812f29e78450b470e2b260622e53579602579c3f5c8593ed4c1556ffe471384feb606a3d9f9312fb6254eaf778778dde34f14d9dee3b14ed3665d274cd7604052ce7e5f").length);
});

test("cose-mac (2 recipient) w/ ECDH and RSA OAEP decode example", () => {
  const encoded = hex("d8618543a1010ea054546869732069732074686520636f6e74656e742e483836c7df315fb93c828350a201381f224a73656e6465722d6b6579a1044565636473615818620d8754d825949442bbdbeef7ef162bbf8da6a21c8e6e018344a1013828a10443727361590100a445323f42e1204b5be3929eddbb0f7b1daee81846fe41c845711af56e24f229fafdf8f0772d77b249f85896c09ecd71a94dd9410a153596c04d3f2ff860df2e6d2f1465e512a0a362286102688c6971db1900936a9f2b0cfdaa2314eb4457c33f0af7932c040102d037eeeae01edcaa6529eb25cdcb857e5975fbc805ac5aaa86f76faaeb44bb6fb71d2463b5229babff01a669fecebc17e40dde57844b44644cac4d410ad733d5d8fd512b73daddedc50f392d111d752f2277342dd812f29e78450b470e2b260622e53579602579c3f5c8593ed4c1556ffe471384feb606a3d9f9312fb6254eaf778778dde34f14d9dee3b14ed3665d274cd7604052ce7e5f");

  const ver = CoseMessage.new_from_bytes(encoded);
  ver.init_decoder(null);

  let key = ecdsaKey(true);

  // Get first recipient and add key
  let i = ver.agent_indices(key.kid)[0];
  ver.agent_key(i, key);

  // Get first recipient header
  let header = ver.agent_header(i);

  // Add the ECDH sender static key and update the header
  header.set_ecdh_key(senderKey());
  ver.agent_set_header(i, header);

  let payload = ver.decode(null, i);
  assert.deepEqual(payload, text("This is the content."));

  key = rsaKey(true);

  // Get second recipient and add key
  i = ver.agent_indices(key.kid)[0];
  ver.agent_key(i, key);

  payload = ver.decode(null, i);
  assert.deepEqual(payload, text("This is the content."));
});

test("detached payload", () => {
  const msg = CoseMessage.new_sign();
  msg.payload = text("This is the content.");

  const header = new CoseHeader();
  header.set_alg(Alg.EDDSA, Bucket.Protected);
  msg.set_header(header);

  const key = eddsaKey(true);
  msg.key(key);

  msg.secure_content(null);
  
  // Encode the final message with the payload detached to be transported separately
  let payload = msg.encode_detached();

  assert.deepEqual(msg.bytes, hex("d28443a10127a0f658406354488f9f290e36cd80e23762e664a5cb03e4267c66a8cffaef7c66d89a40bf2cbb8222432a08e5ee410d8b540c6931d26fb6af673f7e2100655d8bae765c04"));

  const ver = CoseMessage.new_from_bytes(msg.bytes);
  
  // Provide the detached payload
  ver.init_decoder(payload);

  ver.key(key);

  payload = ver.decode(null, null);
  assert.deepEqual(payload, text("This is the content."));
});

test("detached ciphertext", () => {
  const msg = CoseMessage.new_encrypt();
  const header = new CoseHeader();
  header.set_alg(Alg.CHACHA20, Bucket.Protected);
  header.set_iv(hex("89f52f65a1c580933b5261a7"), Bucket.Protected);
  msg.set_header(header);
  msg.payload = text("This is the content.");

  const key = symm256Key();
  msg.key(key);

  msg.secure_content(null);
  
  // Encode the final message with the ciphertext detached to be transported separately
  const ciphertext = msg.encode_detached();

  assert.deepEqual(msg.bytes, hex("d08352a2011818054c89f52f65a1c580933b5261a7a0f6"));

  const ver = CoseMessage.new_from_bytes(msg.bytes);

  // Provide the detached ciphertext 
  ver.init_decoder(ciphertext);
  ver.key(key);
  const payload = ver.decode(null, null);
  assert.deepEqual(payload, text("This is the content."));
});

test("untagged message", () => {
  const msg = CoseMessage.new_sign();
  msg.payload = text("This is the content.");

  const header = new CoseHeader();
  header.set_alg(Alg.EDDSA, Bucket.Protected);
  msg.set_header(header);

  const key = eddsaKey(true);
  msg.key(key);

  msg.secure_content(null);
  msg.encode();

  // Get the untagged message
  const untagged = msg.untagged_bytes();

  assert.deepEqual(untagged, hex("8443a10127a054546869732069732074686520636f6e74656e742e58406354488f9f290e36cd80e23762e664a5cb03e4267c66a8cffaef7c66d89a40bf2cbb8222432a08e5ee410d8b540c6931d26fb6af673f7e2100655d8bae765c04"));
});

test("counter signature on message", () => {
  const msg = CoseMessage.new_sign();
  msg.payload = text("This is the content.");

  let header = new CoseHeader();
  header.set_alg(Alg.EDDSA, Bucket.Protected);
  msg.set_header(header);

  let key = eddsaKey(true);
  msg.key(key);

  // Secure content first
  msg.secure_content(null);

  // Prepare counter signer
  const counter = CoseAgent.new_counter_sig();
  header = new CoseHeader();
  header.set_alg(Alg.EDDSA, Bucket.Protected);
  header.set_kid(key.kid, Bucket.Unprotected);
  counter.set_header(header);

  counter.key(key);

  // Counter sign and attach the counter signature to the message
  msg.sign_counter(counter);
  msg.encode();

  // Verify 
  const ver = CoseMessage.new_from_bytes(msg.bytes);
  ver.init_decoder(null);
  key = eddsaKey(false);

  // Get the message header
  header = ver.header();

  // Get counter index by kid
  const i = header.counter_indices(key.kid)[0];

  // Verify the counter signature with the key
  ver.verify_counter(i, key);

  const counter_header = header.counter_header(i);
  assert.equal(counter_header.alg, Alg.EDDSA);
});

test("counter signature on signer externally signed", () => {
  const msg = CoseMessage.new_sign();
  msg.payload = text("This is the content.");

  const key = eddsaKey(true);

  // Prepare signer
  const agent = new CoseAgent();
  let header = new CoseHeader();
  header.set_alg(Alg.EDDSA, Bucket.Protected);
  agent.set_header(header);
  agent.key(key);

  // Add signer to the message
  msg.add_agent(agent);

  // Secure content first
  msg.secure_content(null);

  // Prepare counter signer
  const counter = CoseAgent.new_counter_sig();
  header = new CoseHeader();
  header.set_alg(Alg.EDDSA, Bucket.Protected);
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

  const ver = CoseMessage.new_from_bytes(msg.bytes);
  ver.init_decoder(null);

  // Get the content to be verified by the counter signer externally
  const tbv = ver.agent_counter_to_verify(0, 0, null);

  // Get the counter signer signature to verify externally
  const sig = ver.agent_header(0).counter_signature(0);

  // Verify externally
  assert.ok(verifyExternal(eddsaKey(false).x, tbv, sig));
});

test("keyset", () => {
  const keyset = new CoseKeySet();
  keyset.add_key(eddsaKey(false));
  keyset.add_key(ecdsaKey(true));
  keyset.add_key(symm256Key());

  keyset.encode();
  assert.deepEqual(keyset.bytes, hex("83a401012006215820d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a02456564647361a601022001215820bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff22582020138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e23582057c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d302456563647361a30104205820849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188024773796d6d323536"));

  const expected = ecdsaKey(true);
  const found = keyset.get_key(expected.kid);
  expected.encode();
  found.encode();

  assert.deepEqual(expected.bytes, found.bytes);

  const verKeyset = new CoseKeySet();
  verKeyset.bytes = keyset.bytes;
  verKeyset.decode();
  verKeyset.encode();
  assert.deepEqual(verKeyset.bytes, keyset.bytes);

  assert.equal(keyset.get_key(text("missing")), undefined);
});

const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
const text = (s) => new TextEncoder().encode(s);

function signExternal(key, content) {
  const privateKey = createPrivateKey({
      key,
      format: "raw-private",
      asymmetricKeyType: "ed25519",
  });

  return sign(null, content, privateKey);
}

function verifyExternal(key, content, signature) {
  const publicKey = createPublicKey({
      key,
      format: "raw-public",
      asymmetricKeyType: "ed25519",
  });

  return verify(null, content, publicKey, signature);
}

function eddsaKey(priv) {
  const key = new CoseKey();
  key.set_kty(Kty.OKP);
  key.set_crv(Crv.ED25519);
  key.set_x(hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
  if (priv) {
    key.set_d(hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
  }
  key.set_kid(text("eddsa"));
  return key;
}

function senderKey(priv) {
  const key = new CoseKey();
  key.set_kty(Kty.EC2);
  key.set_crv(Crv.P_256);
  key.set_x(hex("65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d"));
  key.set_y_parity(true);
  if (priv) {
    key.set_d(hex("aff907c99f9ad3aae6c4cdf21122bce2bd68b5283e6907154ad911840fa208cf"));
  }
  key.set_kid(text("sender-key"));
  return key;
}

function ecdsaKey(priv) {
  const key = new CoseKey();
  key.set_kty(Kty.EC2);
  key.set_crv(Crv.P_256);
  key.set_x(hex("bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff"));
  key.set_y(hex("20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e"));
  if (priv) {
    key.set_d(hex("57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3"));
  }
  key.set_kid(text("ecdsa"));
  return key;
}

function rsaKey(priv) {
  const key = new CoseKey();
  key.set_kty(Kty.RSA);
  key.set_n(hex("BC7E29D0DF7E20CC9DC8D509E0F68895922AF0EF452190D402C61B554334A7BF91C9A570240F994FAE1B69035BCFAD4F7E249EB26087C2665E7C958C967B1517413DC3F97A431691A5999B257CC6CD356BAD168D929B8BAE9020750E74CF60F6FD35D6BB3FC93FC28900478694F508B33E7C00E24F90EDF37457FC3E8EFCFD2F42306301A8205AB740515331D5C18F0C64D4A43BE52FC440400F6BFC558A6E32884C2AF56F29E5C52780CEA7285F5C057FC0DFDA232D0ADA681B01495D9D0E32196633588E289E59035FF664F056189F2F10FE05827B796C326E3E748FFA7C589ED273C9C43436CDDB4A6A22523EF8BCB2221615B799966F1ABA5BC84B7A27CF"));
  key.set_e(hex("010001"));
  if (priv) {
    key.set_rsa_d(hex("0969FF04FCC1E1647C20402CF3F736D4CAE33F264C1C6EE3252CFCC77CDEF533D700570AC09A50D7646EDFB1F86A13BCABCF00BD659F27813D08843597271838BC46ED4743FE741D9BC38E0BF36D406981C7B81FCE54861CEBFB85AD23A8B4833C1BEE18C05E4E436A869636980646EECB839E4DAF434C9C6DFBF3A55CE1DB73E4902F89384BD6F9ECD3399FB1ED4B83F28D356C8E619F1F0DC96BBE8B75C1812CA58F360259EAEB1D17130C3C0A2715A99BE49898E871F6088A29570DC2FFA0CEFFFA27F1F055CBAABFD8894E0CC24F176E34EBAD32278A466F8A34A685ACC8207D9EC1FCBBD094996DC73C6305FCA31668BE57B1699D0BB456CC8871BFFBCD"));
    key.set_p(hex("F331593E147FD3A3235675F0D36A06E5426F7C5E78E49B2ACD3E268BA50E48ED2A52F3B4FA492D6BCF70EB3F915A716078A113652E3FA4C6D50AF8606C2D2C28ECAF083B712D6CEE1263C1205DA03BBBFA6F5C2D8B1A96194089CACB306C844A832E2B032B5F96A7EAB6CFE1107299013C8B0E9F089BBABBC504DD8BC138BA4B"));
    key.set_q(hex("C66B5DDCAB7017E14083F2854F61997F35636C86F2F92B172D2555588EE1ED899BA6B6ADEC0A02024B2E78A91C891256A8571E0EFB3BAC3F41724DE036EC8FA0F93E2CFBDDA59C6FF1816EB3DC938D4E45912423F3F34B7E96C39E2E4D65A3DCD6DFD2B4EF527841001272F77855B6D75D40D54BB65BD1DF8538E96EC4DAD60D"));
    key.set_dp(hex("1F677CFDBE49EF7B7EA1B8A33BB9D260229F20F1562D373864BEA4DD9D97E5A4F2B53991624CB6D7D836DDBA1CBC102E0405D0EA5CF98CFEBC1E298AD20D5749859EE8B23C604053D1FE1DBF5F37C4DEF66D10FB349E5F49AD82DDB435719DF7BD4EE5F107D5D52FA3E8AD9983B538BAE72591E2C98ACAA75ABED1192DFF7457"));
    key.set_dq(hex("2CCC9F13ACCD9146B57755318E3BBE197FA7642090097C162E86485FC75AF173E965D9C7290D1569092A83E9C2DC9BFC5EE3D490935EE4C41F75BC698C5D1B0CC059AE746B95F1DD408CF5BEBC65C038D4F23153C0C7C4DADF1569C890870B5958568ECF755D8C73389DF1C138353A242414F853B0E7C85A0C4D4E3F4949139D"));
    key.set_qinv(hex("7B6E2406FD03BC75EA22AB94A8D242506A6BBFE36BC8132DBBCE50B8425425062B697AFA180F5685E90E11EB5712D2E6E2B24E2A1E7C75D5940E08301E824470EF38561BE3E9D05F9FCA8E6F69A028A928E85E58212E789BA577B80378D7A995FA6AFEA74BE364661A679F82776C5905F43F7A35692986271E594E1D11F9668D"));
  }
  key.set_kid(text("rsa"));
  return key;
}


function symm256Key() {
  const key = new CoseKey();
  key.set_kty(Kty.SYMMETRIC);
  key.set_k(hex("849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188"));
  key.set_kid(text("symm256"));
  return key;
}

function eddsaHeader() {
  const h = new CoseHeader();
  h.set_alg(Alg.EDDSA, Bucket.Protected);
  h.set_kid(hex("00"), Bucket.Unprotected);
  return h;
}
