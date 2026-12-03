# CoseHeader

## Protected and unprotected

Each parameter is placed in one of two buckets when it is set, protected parameters are covered
by the cryptographic operations, while unprotected ones are not and can be changed in transit.
Parameters that affect security, such as `alg`, belong in the protected bucket; a verifier can
then check this with `protected`.

Values are read with getters (`alg()`) and written with setters (`set_alg(...)`). The setters
also record the bucket, which is why the fields are not public.

## Supported parameters

- General: algorithm, critical, content type, key ID, counter signature
- Encryption: IV, Partial IV
- Key agreement: ephemeral key, static key, static key ID, salt, PartyU/PartyV information
- X.509 ([RFC 9360](https://www.rfc-editor.org/rfc/rfc9360)): x5bag, x5chain, x5t, x5u and
their `sender` variants

Parameters that cannot appear together are kept exclusive, for example setting the IV removes
the Partial IV and setting one ECDH sender key (ephemeral, static or static key ID) removes the
others.

The header also holds two inputs of the key derivation context that are never sent in the
message, because both parties must already know them prior to the exchange: `SuppPubInfo`
and `SuppPrivInfo`. They are bound into the derived key, so the recipient must set the same
values before decoding.

# Setter parameters

Setters for parameters that are sent in the message take a [`Bucket`]:

- [`Bucket.Protected`]: protected by the cryptographic operations.
- [`Bucket.Unprotected`]: not protected by the cryptographic operations.
- [`Bucket.Critical`]: protected and listed in `crit`, so a recipient that doesn't understand the
  parameter must reject the message.


Calling a setter again replaces the previous value and placement. Key derivation context parameters
also take a [`Party`] (U or V), and `set_party_identity` takes `Bucket` where `None` uses
it in the key derivation without including it in the message.


## Properties

| Name | Setter | Description |
|------|--------|-------------|
| `protected` | | Labels in the protected bucket. |
| `unprotected` | | Labels in the unprotected bucket. |
| `crit` | | Labels marked as critical. |
| `alg` | `set_alg(alg, bucket)` | Algorithm identifier. |
| `kid` | `set_kid(kid, bucket)` |  Key identifier. |
| `content_type` | `set_content_type_uint(ctyp, bucket)`<br>`set_content_type_tstr(ctyp, bucket)` |  Content-type: a number or a string. |
| `iv` | `set_iv(iv, bucket)` | Initialization Vector. |
| `partial_iv` | `set_partial_iv(p_iv, bucket)` | Partial initialization Vector. |
| `salt` | `set_salt(salt, bucket)`  | Salt for the key derivation. |
| `party_u_identity` | `set_party_identity(id, bucket, Party.U)`  | PartyU identity for key derivation. |
| `party_u_nonce` | `set_party_nonce(nonce, bucket, Party.U)`  | PartyU nonce of the key derivation. |
| `party_u_other` | `set_party_other(other, bucket, Party.U)`  | PartyU other information of thef key derivation context. |
| `party_v_identity` | `set_party_identity(id, bucket, Party.V)`  | PartyV identity for key derivation. |
| `party_v_nonce` | `set_party_nonce(nonce, bucket, Party.V)`  | PartyV nonce of the key derivation. |
| `party_v_other` | `set_party_other(other, bucket, Party.V)`  | PartyV other information of thef key derivation context. |
| `pub_other` | `set_pub_other(pub_other)`  | SuppPubInfo other of the key derivation context. |
| `priv_info` | `set_priv_info(priv_info)`  | SuppPrivInfo of the key derivation context. |
| `static_kid` |  | Key identifier of the sender static key. |
| `x5bag` | `set_x5bag(x5bag, bucket)` | X509 bag of certificates. |
| `x5chain` | `set_x5chain(x5chain, bucket)` | X509 chain of certificates. |
| `x5chain_sender` | `set_x5chain_sender(x5chain, bucket)` | X509 chain of certificates for ECDH. |
| `x5t` | `set_x5t(cert, alg, bucket)`  | Thumbprint of the certificate. |
| `x5t_alg` | | Hash algorithm of `x5t`. |
| `x5t_sender` | `set_x5t_sender(cert, alg, bucket)`  | Thumbprint of the sender certificate. |
| `x5t_sender_alg` | | Hash algorithm of `x5t_sender`. |
| `x5u` | `set_x5u(x5u, bucket)`  | URI of the certificate. |
| `x5u_sender` | `set_x5u_sender(x5u, bucket)` | URI of the sender certificate. |

## Methods

| Name | Description |
|------|-------------|
| `new CoseHeader()` | CoseHeader constructor. |
| `set_ephemeral_key(cosekey, bucket)` | Sets the ephemeral ECDH COSE key. |
| `set_static_key(cosekey, bucket)` | Sets a static ECDH COSE key. |
| `set_static_key_id(kid, cosekey, bucket)` | Sets static ECDH COSE key Id. |
| `set_ecdh_key(cosekey)` | Sets ECDH COSE key without placing it in the message; when decoding a message that only carries its Key Id (static `kid`). |
| `ecdh_key()` | Copy of ECDH key. |
| `set_x5_private(key)` | Sets sender X509 privte key in DER format. |
| `counters_len()` | Get the number of counter signatures. |
| `counter_header(c)` | Copy of counter signature `c` header. |
| `counter_signature(c)` | Signature bytes of counter signature `c`, for external verification. | 
| `counter_indices(kid)` | Indices of the countr signatures with `kid` (multiple can match as `kid` is not unique). |
