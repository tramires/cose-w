# Constants 

The identifiers are JS enums whose values are the [IANA COSE registry values](https://www.iana.org/assignments/cose/cose.xhtml), so they are plain
numbers: `Alg.ES256 === -7`. Setters take numbers, so identifiers not listed here (for example,
for external signing) can be passed directly.

## Alg

### Signing 

| Name | Value |
|------|-------|
| `Alg.ES256` | -7 |
| `Alg.ES384` | -35 |
| `Alg.ES512` | -36 |
| `Alg.ES256K` | -47 |
| `Alg.EDDSA` | -8 |
| `Alg.PS256` | -37 |
| `Alg.PS384` | -38 |
| `Alg.PS512` | -39 |


### Content Encryption 

| Name | Value |
|------|-------|
| `Alg.A128GCM` | 1 |
| `Alg.A192GCM` | 2 |
| `Alg.A256GCM` | 3 |
| `Alg.CHACHA20` | 24 |
| `Alg.AES_CCM_16_64_128` | 10 |
| `Alg.AES_CCM_16_64_256` | 11 |
| `Alg.AES_CCM_64_64_128` | 12 |
| `Alg.AES_CCM_64_64_256` | 13 |
| `Alg.AES_CCM_16_128_128` | 30 |
| `Alg.AES_CCM_16_128_256` | 31 |
| `Alg.AES_CCM_64_128_128` | 32 |
| `Alg.AES_CCM_64_128_256` | 33 |


### MAC

| Name | Value |
|------|-------|
| `Alg.HMAC_256_64` | 4 |
| `Alg.HMAC_256_256` | 5 |
| `Alg.HMAC_384_384` | 6 |
| `Alg.HMAC_512_512` | 7 |
| `Alg.AES_MAC_128_64` | 14 |
| `Alg.AES_MAC_256_64` | 15 |
| `Alg.AES_MAC_128_128` | 25 |
| `Alg.AES_MAC_256_128` | 26 |

### Key Distribution

| Name | Value |
|------|-------|
| `Alg.DIRECT` | -6 |
| `Alg.DIRECT_HKDF_SHA_256` | -10 |
| `Alg.DIRECT_HKDF_SHA_512` | -11 |
| `Alg.DIRECT_HKDF_AES_128` | -12 |
| `Alg.DIRECT_HKDF_AES_256` | -13 |
| `Alg.A128KW` | -3 |
| `Alg.A192KW` | -4 |
| `Alg.A256KW` | -5 |
| `Alg.ECDH_ES_HKDF_256` | -25 |
| `Alg.ECDH_ES_HKDF_512` | -26 |
| `Alg.ECDH_SS_HKDF_256` | -27 |
| `Alg.ECDH_SS_HKDF_512` | -28 |
| `Alg.ECDH_ES_A128KW` | -29 |
| `Alg.ECDH_ES_A192KW` | -30 |
| `Alg.ECDH_ES_A256KW` | -31 |
| `Alg.ECDH_SS_A128KW` | -32 |
| `Alg.ECDH_SS_A192KW` | -33 |
| `Alg.ECDH_SS_A256KW` | -34 |
| `Alg.RSA_OAEP_1` | -40 |
| `Alg.RSA_OAEP_256` | -41 |
| `Alg.RSA_OAEP_512` | -42 |

### Hash (for `x5t`) 

| Name | Value |
|------|-------|
| `Alg.SHA_256` | -16 |


## Kty

| Name | Value |
|------|-------|
| `Kty.OKP` | 1 |
| `Kty.EC2` | 2 |
| `Kty.RSA` | 3 |
| `Kty.SYMMETRIC` | 4 |
| `Kty.RESERVED` | 0 |

## Crv 

| Name | Value |
|------|-------|
| `Crv.P_256` | 1 |
| `Crv.P_384` | 2 |
| `Crv.P_521` | 3 |
| `Crv.X25519` | 4 |
| `Crv.X448` | 5 |
| `Crv.ED25519` | 6 |
| `Crv.ED448` | 7 |
| `Crv.SECP256K1` | 8 |

## KeyOp 

| Name | Value |
|------|-------|
| `KeyOp.KEY_OPS_SIGN` | 1 |
| `KeyOp.KEY_OPS_VERIFY` | 2 |
| `KeyOp.KEY_OPS_ENCRYPT` | 3 |
| `KeyOp.KEY_OPS_DECRYPT` | 4 |
| `KeyOp.KEY_OPS_WRAP` | 5 |
| `KeyOp.KEY_OPS_UNWRAP` | 6 |
| `KeyOp.KEY_OPS_DERIVE` | 7 |
| `KeyOp.KEY_OPS_DERIVE_BITS` | 8 |
| `KeyOp.KEY_OPS_MAC` | 9 |
| `KeyOp.KEY_OPS_MAC_VERIFY` | 10 |


`Bucket` and `Party` are described in [CoseHeader](CoseHeader.md#setter-parameters).
