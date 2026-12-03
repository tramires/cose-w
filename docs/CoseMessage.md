# CoseMessage


## Optional parameters

`external_aad`/`aad`, `init_decoder`'s `payload` and `decode`'s `agent` are optional: pass `null` for none.

## Constructors

| Name |  Description |
|------|--------------|
| `CoseMessage.new_sign()` | Initiates a COSE sign message type (cose-sign1 and cose-sign). | 
| `CoseMessage.new_encrypt()` | Initiates a COSE encrypt message type (cose-encrypt0 and cose-encrypt). | 
| `CoseMessage.new_mac()` | Initiates a COSE mac message type (cose-mac0 and cose-mac). | 
| `CoseMessage.new_from_bytes(bytes)` | Creates the COSE message structure matching the tag of the given COSE message `bytes`; requires a tagged message; for untagged ones, use the respective previous constructor. | 

## Properties

| Name | Setter | Description |
|------|--------|-------------|
| `bytes` | `msg.bytes = bytes` | Encoded message bytes. | 
| `payload` | `msg.payload = payload` | Payload of the message. | 
| `header()` | `set_header(header)` | Copy of the header of the message. `set_header` moves the object in. | 

## Encoding 

| Name | Description |
|------|-------------|
| `key(cosekey)` | Adds the COSE key to the message for single-agent message types (cose-sign1, cose-encrypt0, cose-mac0). |
| `secure_content(external_aad)` | Secures the content, sign, encrypt or MAC depending on the COSE message type.
| `encode()` | Encodes the message after `secure_content` into `bytes`.
| `encode_detached()` | Encodes the message `bytes` without its content, and returns it (payload for sign/mac, ciphertext for encrypt) to transport separately. |
| `untagged_bytes()` | `bytes` without the leading CBOR tag, for protocols that know the message type from context. `undefined` before encoding. |


## Decoding

| Name | Description |
|------|-------------|
| `init_decoder(payload)` | Parses `bytes` into the header, content and signers/recipients.  `payload`: the detached content, or `null`|
| `decode(external_aad, agent)` | Verifies or decrypts the message and returns its payload. `agent`: the signer/recipient index, or `null` for single-agent message types. | 


## Signers and recipients 

| Name | Description |
|------|-------------|
| `add_agent(agent)` | Adds a COSE agent to the message for multi-agent message types (cose-sign, cose-encrypt, cose-mac); the agent object is moved in. |
| `agents_len()` | Returns the number of agents in the message. |
| `agent_indices(kid)` | Indices of the signers/recipients with `kid` (multiple can match as `kid` is not unique). |
| `agent_header(i)` | Copy of agent `i`'s header. |
| `agent_set_header(i, header)` | Replaces agent `i` header (moved in) to set what decoding needs but the message doesn't carry (sender static key, unsent KDF inputs), or change unprotected parameters before re-encoding. |
| `agent_key(i, key)` | Sets the agent `i` COSE key.


## Counter Signatures

Counter signatures need the content secured first (`secure_content`), otherwise they fail with `NotSecured`.

| Operation | On the message | On agent `i` |
|-----------|----------------|--------------|
| Sign and attach | `sign_counter(counter, aad)` | `agent_sign_counter(i, counter, aad)` |
| Verify | `verify_counter(counter_index, key, aad)` | `agent_verify_counter(i, counter_index, key, aad)` |
| Bytes to sign externally | `counter_to_sign(counter, aad)` | `agent_counter_to_sign(i, counter, aad)` |
| Attach an external counter | `add_counter_sig(counter)` | `agent_add_counter_sig(i, counter)` |
| Bytes to verify externally | `counter_to_verify(counter_index, aad)` | `agent_counter_to_verify(i, counter_index, aad)` |

`sign_counter` and `add_counter_sig` move the counter signer object in, while `counter_to_sign` updates the counter signer object passed.
