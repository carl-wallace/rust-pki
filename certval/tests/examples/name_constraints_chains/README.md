# name_constraints_chains

P-256 test chains for `tests/trust_anchor_name_constraints.rs` and `tests/uri_name_constraints.rs`.
Every path is a root, one intermediate and a leaf. The two roots (`Test Root`) share one key and
subject, as do the two intermediates (`Test CA`), so any intermediate can sit under either root and
any leaf under either intermediate.

| File | Name constraints | SAN |
|---|---|---|
| `root-open.der` | — | — |
| `root-dns-b.der` | permitted DNS `b.example.test` | — |
| `ca-open.der` | — | — |
| `ca-uri-except-a.der` | excluded URI `a.example.test` | — |
| `ca-uri-b.der` | permitted URI `b.example.test` | — |
| `leaf-none.der` | — | — |
| `leaf-dns-a.der` | — | DNS `www.a.example.test` |
| `leaf-dns-b.der` | — | DNS `www.b.example.test` |
| `leaf-uri-a.der` | — | URI `https://a.example.test/test` |
| `leaf-uri-b.der` | — | URI `https://b.example.test/test` |
| `leaf-uri-urn.der` | — | URI `urn:example:test` |
| `leaf-uri-v4.der` | — | URI `https://192.0.2.1/info` |
| `leaf-uri-v6.der` | — | URI `https://[2001:db8::1]/info` |
| `leaf-uri-opaque.der` | — | URI `urn:example:https://b.example.test/` |

Every certificate is valid until 2035-01-01. The tests pin the time of interest to 2027-01-01 and
turn revocation checking off.

Taken from an external name-constraints review sent privately in December 2026, which generated
them with fresh keys that were not kept.
