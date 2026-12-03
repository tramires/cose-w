# CoseKey

## Properties

| Name | Setter | Description |
|------|--------|-------------|
| `bytes` | `key.bytes = bytes` | The encoded COSE key. | 
| `kty` | `set_kty(kty)` | COSE key type identifier. |
| `kid` | `set_kid(kid)` | Key identifier. |
| `alg` | `set_alg(alg)` | Algorithm the key is restricted to. |
| `crv` | `set_crv(crv)` | EC2/OKP curve. |
| `key_ops` | `set_key_ops(key_ops)` | Permitted key operations. |
| `base_iv` | `set_base_iv(b_iv)` | Base intitalization vector. |
| `x` | `set_x(x)` | EC2/OKP x-coordinate. |
| `y` | `set_y(y)` | EC2 y-coordinate; replaces `y_parity`. |
| `y_parity` | `set_y_parity(y_parity)` | Sign bit of the y-coordinate for compressed EC2 points.  Replaces `y`. |
| `d` | `set_d(d)` | EC2/OKP private key. |
| `k` | `set_k(k)` | Symmetric key. |
| `n` | `set_n(n)` | RSA modulus. |
| `e` | `set_e(e)` | RSA public exponent. |
| `rsa_d` | `set_rsa_d(d)` | RSA private exponent. |
| `p` | `set_p(p)` | RSA first prime factor. |
| `q` | `set_q(q)` | RSA second prime factor. |
| `dp` | `set_dp(dp)` | RSA first factor CRT exponent. |
| `dq` | `set_dq(dq)` | RSA second factor CRT exponent. |
| `qinv` | `set_qinv(qinv)` | RSA first CRT coefficient. |
| `other` | `set_other(other)` | RSA other primes information, (r\_i, d\_i, t\_i); triples of `Uint8Array`. |


## Methods 

| Name | Description |
|------|-------------|
| `new CoseKey()` | CoseKey constructor. | 
| `unset_alg()` | Removes the algorithm restriction from the key. | 
| `encode()` | Encodes the Key into `bytes`. | 
| `decode()` | Decodes the `bytes` into the Key's parameters. |
