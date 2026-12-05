# CoCreate DNS record data

A CoCreate DNS record is an ordinary CoCreateDB object in the array for its owner name. Its `type` may be one mnemonic, numeric code, decimal string, or `TYPE<number>`. `ttl` is seconds. `data` contains structured RDATA for supported codecs; `rdataHex` contains complete raw wire RDATA for generic types.

| Type | Structured `data` |
| --- | --- |
| A, AAAA | IPv4 or IPv6 address string |
| CNAME, DNAME, NS, PTR | Domain name string |
| SOA | `mname`, `rname`, `serial`, `refresh`, `retry`, `expire`, `minimum` |
| TXT | String or list of strings; each character string is limited to 255 UTF-8 bytes |
| MX | `preference`, `exchange` |
| SRV | `priority`, `weight`, `port`, `target` |
| CAA | `flags`, `tag`, `value` |
| URI | `priority`, `weight`, `target` |
| SVCB, HTTPS | `priority`, `target`, `params`; ALPN and address hints use arrays, ECH uses base64, unknown numeric params use hex |
| DS, CDS | `keyTag`, `algorithm`, `digestType`, `digest` (hex) |
| DNSKEY, CDNSKEY | `flags`, `protocol` (defaults to 3), `algorithm`, `publicKey` (base64) |
| SSHFP | `algorithm`, `fingerprintType`, `fingerprint` (hex) |
| TLSA, SMIMEA | `usage`, `selector`, `matchingType`, `associationData` (hex) |
| NAPTR | `order`, `preference`, `flags`, `services`, `regexp`, `replacement` |
| HINFO | `cpu`, `os` |
| RP | `mbox`, `txt` domain names |
| CERT | `certType`, `keyTag`, `algorithm`, `certificate` (base64) |
| RRSIG | `typeCovered`, `algorithm`, `labels`, `originalTTL`, `expiration`, `inception`, `keyTag`, `signerName`, `signature` (base64) |
| NSEC | `nextDomain`, `types` |
| NSEC3 | `hashAlgorithm`, `flags`, `iterations`, `salt` (hex), `nextHashedOwnerName`, `types` |
| NSEC3PARAM | `hashAlgorithm`, `flags`, `iterations`, `salt` (hex) |
| OPENPGPKEY | Base64 string |

For a type without a dedicated structured codec, store its assigned numeric type code (or `TYPE<number>`) and raw RDATA:

```json
{ "type": 65000, "ttl": 60, "rdataHex": "0102aabb" }
```

Raw data must be the complete RDATA payload without the DNS RR header. Domain names embedded in raw RDATA must use uncompressed DNS wire-name encoding because compression pointers depend on message offsets. The generic resolver returns such records as raw data without interpreting their contents.

`OPT` is message metadata rather than a stored zone record. CoCreate DNS can serve stored DNSSEC records, but zone signing and DNSSEC proof generation are outside the module.
