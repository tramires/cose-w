# CoseAgent

A signer, a recipient or a counter signer.

## Optional parameters

`external_aad`/`aad` is optional: pass `null` for none.

## Constructors:

| Name |  Description |
| ---- | ----------- |
| `new CoseAgent()` | Signer or recipient. | 
| `CoseAgent.new_counter_sig()` | Counter signer. | 

## Properties

| Name | Access | Description |
|------|--------|-------------|
| `payload` | `read` | Signature (signer) or encrypted key (recipient). |

## Methods 

| Name | Description |
|------|-------------|
| `header()` | Copy of the header. To change it, build a header and use `set_header`. |
| `set_header(header)` | Sets the header. The header object is moved in. |
| `key(key)` | Sets the key used to sign, verify, encrypt or decrypt. |
| `sign_counter(counter, external_aad)` | Sign `counter` over this agent and attaches it. |
| `verify_counter(index, key, external_aad` | Verifies counter signature `index` with `key`. |
| `counter_to_sign(counter, external_aad` | Bytes to sign externally for `counter`. |
| `add_signature(signature)` | Adds an externally made signature. | 
| `add_counter_signature(counter)` | Attaches an exteranlly signed counter signer. | 
| `counter_to_verify(index, external_aad)` | Bytes to verify externally for counter `index`. | 

