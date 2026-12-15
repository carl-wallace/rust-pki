# certval

![Apache2/MIT licensed][license-image]
![Rust Version][rustc-image]
![no_std compatible][no-std-image]
![unsafe forbidden][unsafe-image]

Pure Rust implementation of X.509 public key infrastructure certification path validation algorithm described in [RFC 5280] as 
as augmented by [RFC 5937]. Support for certification path building and revocation status determination is also included. 

ASN.1 encoders and decoders and cryptographic support are primarily provided by various [RustCrypto] libraries.

A change log is available at the root of the `certval` project.

[PITTv3](https://github.com/carl-wallace/rust-pki/tree/main/pittv3), in this repository, is a complete application
built on certval, as a command-line tool, a desktop application and a browser application. For a short demonstration,
see [certval-verify](https://github.com/carl-wallace/certval-verify), a certificate validator in one source file that
takes its trust anchors and CA certificates from the `certval_stores_*` crates.

## Crate Feature Flags

The certval library provides feature gates that enable varying levels of support.

- `default-features = false` provides path validation support for no-std applications without bundled crypto callbacks, revocation status determination or multi-thread support. Certificates and partial paths can be provided via a CBOR file, providing rich certification path development support for environments in which new CAs are introduced infrequently.
- `rustcrypto`, enabled by default, includes the bundled hashing and ECDSA verification callbacks. Enable it explicitly when disabling default features if these callbacks are wanted. `rsa`, `eddsa` and `pqc` also enable it.
- `revocation` augments the `default-features = false` feature by adding support for processing CRLs and OCSP responses that are provided by the caller, such as may have been obtained by stapling to a higher level protocol.
- `std` augments the `default-features = false` feature by adding support for obtaining artifacts via the file system and addition of support for multi-threaded use.
- `revocation,std` augments the `std` feature by adding support for processing CRLs and OCSP responses that are provided by the caller or obtained via the file system.
- `remote` is enabled by default (alongside `webpki` and `rustcrypto`). It replaces and augments the `revocation,std` features by adding support for retrieving certificates via URIs expressed in SIA and AIA extensions, for retrieving CRLs via URIs expressed in CRL DP extensions, and for interacting with OCSP responders via URIs expressed in AIA extensions.
- `pqc` adds support for ML-DSA (FIPS 204), including the hash-ML-DSA-with-SHA-512 variants, and SLH-DSA (FIPS 205), using the [ml-dsa](https://crates.io/crates/ml-dsa) and [slh-dsa](https://crates.io/crates/slh-dsa) implementations, plus composite ML-DSA signatures. Object identifiers for the standardized algorithms come from `const_oid`'s FIPS 204 and FIPS 205 tables; the composite and pre-standardization identifiers are declared in certval's own `pqc_oids` module.
- `webpki` adds support for instantiating TaSource instances using trust anchors from the [webpki-roots](https://crates.io/crates/webpki-roots) crate
- `capi` reads Microsoft CryptoAPI system certificate stores into a `TaSource` or `CertSource`, and offers a `CertVector` that writes to one. Windows-only in effect: the dependency is target-gated and the code is `cfg(windows)`, so enabling it elsewhere is inert rather than an error. Implies `std`. Not enabled by default.
- `rsa` enables use of the RSA algorithm. RSA support is not enabled by default.
- `eddsa` enables use of the Ed25519 algorithm. Ed25519 support is not enabled by default.
- `sha1_sig` enables verification of `sha1WithRSAEncryption` signatures. It implies `rsa` and is not enabled by default.

### Selecting a cryptographic provider

Ordinary default-feature builds retain the bundled callbacks: `default` includes
`remote`, `webpki`, and `rustcrypto`, and `populate_5280_pki_environment` installs the
bundled hashing and signature-verification callbacks. RSA, Ed25519, and post-quantum
signature implementations remain opt-in.

**Migration is required for existing `default-features = false` consumers that relied
on the bundled callbacks.** Add `rustcrypto` to their feature list, retaining any
other features they already select. Previously these callbacks were available without
an explicit backend feature. This is an intentional feature-specific API and behavior
change in the pre-1.0 release line; compatibility of ordinary default builds does not
make every existing feature combination backward compatible.

The following manifest alternatives use a local checkout containing this unreleased
change. Use the corresponding release or source dependency when adopting it.

Ordinary defaults, including the bundled backend:

```toml
[dependencies]
certval = { path = "../rust-pki/certval" }
```

A no-std consumer retaining the bundled hashing and ECDSA callbacks explicitly:

```toml
[dependencies]
certval = { path = "../rust-pki/certval", default-features = false, features = ["rustcrypto"] }
```

An application supplying its own callbacks, with local revocation support and filesystem
utilities:

```toml
[dependencies]
certval = { path = "../rust-pki/certval", default-features = false, features = ["std", "revocation"] }
```

Omit `std` from the last example when filesystem utilities are not needed in a no-std
application. `std` and `revocation` do not enable the bundled backend.

### Application-provided cryptography

Without `rustcrypto`, `populate_5280_pki_environment` still installs RFC 5280 path
validation and OID lookup. Certificate-path, CRL, and OCSP verification use the callback
registered with `add_verify_signature_message_callback`. Register
`add_calculate_hash_callback` for operations that need application-provided hashing.
Digest and context callbacks serve their respective APIs; they do not automatically
adapt message verification to those APIs.

When callback dispatch is needed, no matching callback returns `Error::Unrecognized`.
Certificate-path validation reports signature-verification failures as
`PathValidation(SignatureVerificationFailure)`. A configured signature cache can satisfy
an already verified input before dispatch; otherwise verification requires a provider.

Feature selection also changes the public API: `certval::util::crypto` and its re-exported
bundled functions, including `calculate_hash_rust_crypto`,
`verify_signature_digest_rust_crypto`, and `verify_signature_message_rust_crypto`, are
available only with `rustcrypto`. The callback traits and registration methods remain
available for an external provider. Existing direct imports of bundled functions must
retain the feature or migrate to application-provided callbacks.

The `rsa`, `eddsa`, and `pqc` features each imply `rustcrypto`; `sha1_sig` implies it
through `rsa`. These features select bundled algorithm implementations. An external
provider's ability to verify an RSA signature does not itself require enabling `rsa`.
Cargo features are additive: another dependency enabling default features, `rustcrypto`,
`rsa`, `eddsa`, or `pqc` for the same resolved certval package can re-enable the bundled
backend. `default-features = false` on one dependency is not a global exclusion.

The external-provider configuration retains ASN.1 and public-key format parsers, hashing
used internally for identifiers and caches, and the PKCS #1 public-key parser. The
configured `PS_MIN_RSA_MODULUS_BITS` check for trust-anchor and intermediate CA signing
keys applies independently of the signature provider and the `rsa` feature; omitting
bundled RSA arithmetic does not disable that policy. Trust-anchor selection and the
application's certificate and revocation settings remain separate from provider
selection.

## Not Supported

Revocation:

Each fails closed and, at present, there are no plans to add support for any of these.

- **Delta CRLs.** Neither indexed nor considered; a scope that requires one fails rather than
  falling back to the base CRL.
- **CRLs scoped by `onlySomeReasons`.** Coverage is not accumulated across reason-partitioned
  CRLs, so such a CRL is discarded and a certificate it alone would cover is left undetermined.
- **CRLs verified by any key other than the one that verifies the certificate.** Designated CRL
  signing certificates, indirect CRLs (`Error::UnsupportedIndirectCrl`) and CA key rollover
  certificates all fall under this.
- **OCSP responses or responder certificates validated through CA key rollover certificates.**
- **Locally authorized OCSP responders.** A response must be signed by the issuing CA or by a
  responder it delegated, which certval checks through the `id-kp-OCSPSigning` EKU.

Other:
- **This is not a TLS verifier.** Web PKI-specific behavior is out of scope, which is what the
  `webpki::` x509-limbo mismatches noted below record.

## Sample Usage

The suite of [PITTv3](https://github.com/carl-wallace/rust-pki/tree/main/pittv3) applications uses the `certval` library and can serve as sample code for usage in command
line, desktop, and WASM contexts.

## Trust stores

`certval` takes trust anchors and CA certificates; it does not ship any. The
[certval-stores](https://github.com/carl-wallace/certval-stores) family supplies them as provider
crates — one per trust community, each embedding anchors and a CA store with partial paths already
computed, composable into a `PkiEnvironment`. Nothing in a consumer's build fetches anything: the
material is committed, and refreshing it from its publisher happens in that repository rather than
at build time. How that works, and what signs each source, is
[MAINTENANCE.md](https://github.com/carl-wallace/certval-stores/blob/main/MAINTENANCE.md).

## ⚠️ Security Warning

The implementation contained in this crate has never been independently audited.

It has been tested against the following test suites, both of which run in CI:

- **x509-limbo** — corpus at `554528a` (2026-09-23): 9,802 cases, of which 9,747 reach the
  expected result: **99.44%**. Every one of the 55 mismatches is a certificate the corpus rejects
  and this crate accepts. 52 are `webpki::` (30), `rfc5280::` (20) and `rfc9881::` (2) cases
  enforcing a rule for issuers rather than for path validation, such as a missing key identifier, a
  zero serial number or a key usage bit an ML-DSA key may not assert, or a Web PKI check such as the
  subject CN repeating a SAN entry; this crate is a path validator rather than a TLS verifier or a
  linter. The other 3 are `crl::` cases where this crate relies on a CRL that breaks the CRL
  profile, by omitting `CRLNumber`, marking it critical or listing a serial number twice, rather
  than leaving the status undetermined. Every other namespace is clean, `cve::` and
  `pathological::` included. The harness is `support/x509-limbo-tests`, and CI regenerates its
  results file and fails on any diff, so a change in conformance cannot land unremarked.
- **NIST PKITS** — sections 4.1 through 4.14 and 4.16, in seventeen editions: the original RSA-2048
  material, a P-256 re-issue, and fifteen post-quantum re-issues (ML-DSA-44/65/87 and twelve SLH-DSA
  parameter sets). Editions that carry no CRLs skip the revocation cases (§4.4, plus seven named
  cases in §4.7 and §4.14); the harness asserts that every case it did not explicitly skip reached
  the end of validation, so a run cannot quietly no-op.

Neither suite is a substitute for an audit.

## Minimum Supported Rust Version (MSRV) Policy

This crate requires **Rust 1.89** at a minimum.

MSRV increases are not considered breaking changes and can happen in patch releases.

The crate MSRV accounts for all supported targets and crate feature combinations, excluding
explicitly unstable features.

## License

All crates licensed under either of the following, at your option:

- [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)
- [MIT license](http://opensource.org/licenses/MIT)

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

[//]: # (badges)

[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.89+-blue.svg
[no-std-image]: https://img.shields.io/badge/no__std-compatible-blue.svg
[unsafe-image]: https://img.shields.io/badge/unsafe-forbidden-success.svg

[//]: # (links)

[RustCrypto]: https://github.com/rustcrypto
[RFC 5280]: https://datatracker.ietf.org/doc/html/rfc5280
[RFC 5937]: https://datatracker.ietf.org/doc/html/rfc5937
