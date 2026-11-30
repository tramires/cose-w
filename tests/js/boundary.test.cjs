const test = require("node:test");
const assert = require("node:assert/strict");
const {CoseMessage, CoseHeader, CoseKey, CoseAgent, Alg, Kty, Crv, Bucket } = require("../../pkg/cose.js");

const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));

function eddsaKey() {
  const key = new CoseKey();
  key.set_kty(Kty.OKP);
  key.set_crv(Crv.ED25519);
  key.set_x(hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
  key.set_d(hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
  key.set_kid(hex("00"));
  return key;
}


function eddsaHeader() {
  const h = new CoseHeader();
  h.set_alg(Alg.EDDSA, Bucket.Protected);
  h.set_kid(hex("00"), Bucket.Unprotected);
  return h;
}

test("sign1 round trip", () => {
  const msg = CoseMessage.new_sign();
  msg.payload = new TextEncoder().encode("This is the content.");
  msg.set_header(eddsaHeader());
  msg.key(eddsaKey());
  msg.secure_content(null);
  msg.encode();

  const dec = CoseMessage.new_from_bytes(msg.bytes);
  dec.init_decoder(null);
  dec.key(eddsaKey());
  assert.deepEqual(dec.decode(null, null), new TextEncoder().encode("This is the content."))
});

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
  msg.payload = new TextEncoder().encode("This is the content.");

  const signer = new CoseAgent();
  signer.set_header(eddsaHeader());
  signer.key(eddsaKey());

  msg.add_agent(signer);
  msg.secure_content(null);

  const counter = CoseAgent.new_counter_sig();
  counter.set_header(eddsaHeader());
  counter.key(eddsaKey());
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
  msg.key(eddsaKey());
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
