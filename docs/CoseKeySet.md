# CoseKeySet

## Properties

| Name | Setter | Description |
|------|--------|-------------|
| `bytes` | `keyset.bytes = bytes` | COSE\_KeySet encoded bytes. |

## Methods

| Name | Description |
|------|-------------|
| `new CoseKeySet()` | COSE\_KeySet constructor. | 
| `add_key(cosekey)` | Adds a COSE key to the COSE\_KeySet. | 
| `get_key(kid)` | Returns a copy of the COSE key from the COSE\_KeySet with a given Key ID, or `undefined` if the Key ID isn't present. |
| `encode()` | Encodes the COSE\_KeySet into `bytes`. | 
| `decode()` | Decodes `bytes` into COSE\_KeySet object. | 
