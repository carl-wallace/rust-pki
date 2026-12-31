# Changelog
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html), except that
an increase to the minimum supported Rust version is not treated as a breaking change.

*The 0.1.x entries below describe an unpublished library as it stood at each of those dates,
and are retained as history. None was published to crates.io. For what the crate does now,
see the most recent entry.*

## [0.2.0-rc.7] - 2027-01-02

### Fixed
- Requires x509-cert 0.3.2, which corrects the IssuingDistributionPoint OID used in CRLs.
- ML-DSA and SLH-DSA signatures that do not verify are logged at debug rather than error. Failure
  is an expected answer when `is_self_signed` probes a CA-issued certificate; the caller reports
  the outcome, as with the other verifiers.
- Trust-anchor constraint enforcement preserves the caller's initial path-length limit when the
  anchor asserts none, and applies `TrustAnchorInfo` limits without truncating their `u32` values.
  Explicit anchor limits can still tighten the caller's limit; the default remains 15.
- Dynamic path building no longer reports no path when the certificate pool holds the target's
  issuer but not a certificate above it. The AIA and SIA URIs of the pool certificates above the
  target are now collected for the next fetch.
- `StapledRevocationData` staples the OCSP response whose matching `SingleResponse` is current at
  the time of interest and newest by thisUpdate, rather than the first response that matches.
- When trust-anchor and caller permitted subtrees are disjoint for a name form, names of that form
  are rejected. The empty intersection was lost when saved to settings, restoring the caller's
  subtrees (RFC 5937 section 3.2).
- A URI constraint, permitted or excluded, rejects a URI without an authority holding a DNS host
  name, including URNs and IP literals, as RFC 5280 section 4.2.1.10 requires. The authority must
  follow the scheme directly, so a later `://` cannot supply a host.
- `HttpCertificateFetcher` re-reads the URI blocklist before each fetch, so entries CRL retrieval
  adds during a run are no longer erased, and writes its state files only when a fetch changes them.
- `decode_pem_to_ders` returns the certificates in a certs-only PKCS #7 message that is in base64
  without PEM armor, as EST servers return one, or is followed by extra bytes, such as a newline.
- Path building for a target without a usable authority key identifier tries every CA that has the
  issuer's name, rather than the first one found.

### Added
- `prepare_paths` builds the paths to a target from certificates the caller holds, such as those a
  signed message carried, without registering them on the `PkiEnvironment`.
- Dynamic building stops with `DynamicBuildStop::FetchLimit` once its fetches have added
  `PS_MAX_AIA_SIA_CERTS` certificates. Certificates the pool held when the run began are not
  counted.
- A default-enabled `rustcrypto` feature for the bundled hashing and signature-verification
  callbacks. Applications can omit it and register their own callbacks while retaining
  format parsers and internal identifier/cache hashing.

### Changed
- RSA minimum-key-size policy applies independently of the signature provider and the
  `rsa` feature. The PKCS #1 public-key format parser remains available without bundled
  RSA arithmetic; the configured minimum for trust-anchor and intermediate CA signing
  keys is still enforced with an external provider.
- Building partial paths verifies each certificate against each possible issuer once, rather than
  once for every path the two are on.

### Compatibility and migration
- Ordinary default-feature builds retain the bundled callback behavior. Existing
  `default-features = false` consumers that relied on those callbacks **must explicitly
  enable `rustcrypto`** or provide their own hashing and signature-verification callbacks.
  This is an intentional feature-specific API and behavior change in the pre-1.0 release
  line, not a claim of backward compatibility for every existing feature combination.
- `certval::util::crypto` and its re-exported bundled functions are available only with
  `rustcrypto`. Callers importing those functions must retain that feature or migrate their
  imports and callback registration. Direct dispatch without a matching callback returns
  `Error::Unrecognized`; certificate-path signature-verification failures are reported as
  `PathValidation(SignatureVerificationFailure)`. Existing signature-cache hits can satisfy
  verification before callback dispatch.
- External providers register a message-verification callback for certificate paths,
  CRLs, and OCSP, plus a hashing callback as needed. Digest and context callbacks do not
  automatically adapt message verification to those APIs.
- `rsa`, `eddsa`, and `pqc` each enable `rustcrypto`; `sha1_sig` enables it through `rsa`.
  Cargo's additive feature resolution can also enable the bundled backend through another
  dependency on the same resolved package. Disabling defaults for one dependency does not
  guarantee its exclusion from the final graph.
- See the README's provider-selection examples for default builds, explicit bundled
  callbacks with defaults disabled, and application-provided callbacks.
- In `PS_INITIAL_PERMITTED_SUBTREES`, an empty list for a name form now permits no names of that
  form; it previously left the form unconstrained. Omit the form, or use `null`, to leave it
  unconstrained. Empty excluded lists still exclude nothing.
- Under a URI name constraint, host labels may contain only letters, digits, hyphens and
  underscores. Empty or over-long labels, labels beginning or ending with a hyphen, and
  non-numeric ports are rejected. Unconstrained URIs are unaffected.

## [0.2.0-rc.6] - 2026-12-11

### Removed
- `PR_BLOCKLIST_USAGE` and `PR_ALLOWLIST_USAGE`, with their `CertificationPathResults` accessors
  (`get_`/`set_blocklist_usage`, `get_`/`set_allowlist_usage`, `set_blocklist_usage_for_item`,
  `set_allowlist_usage_for_item`), and `PathValidationStatus::CertificateBlocklisted`: parts of a
  certificate blocklist and allowlist that was never implemented, so nothing set or returned them.
  A caller can block or allow certificates with a `RevocationStatusCache` registered ahead of any
  other, answering `CertificateRevoked` or `Valid` from `get_status`; the outcome is reported as
  revoked, or valid, from the cache.

### Added
- `CertSource` tracks through what index its partial paths are complete, and
  `expand_partial_paths` finds only the paths that certificates appended since then make possible,
  checking signatures on the new links alone. `find_all_partial_paths` is refactored onto the same
  helpers and its output is unchanged.
- `build_and_validate_local`, the synchronous counterpart of `build_and_validate`: one
  `run_local` pass over a shared `PkiEnvironment`, fetching nothing.
- `BuildOutcome::no_paths`: why the builder found no path for the target, when it gave a reason
  (for instance, no certificate source registered).

### Changed
- `BuildOutcome::summary` is an `Option`, `None` from `build_and_validate_local`.
- `build_and_validate` takes a `Stapler`, as `BuildAndValidate::run` does; pass `NoStapler` for the
  previous behavior.
- `BuildAndValidate::run` expands partial paths after each pass's fetches.
- "Not usable" is logged only for an OCSP response that leaves the status undetermined, not for a
  verified "revoked" response.
- A stapled CRL is tried when the stapled OCSP response for the same certificate leaves its status
  undetermined, in `check_revocation` and `check_revocation_local`; it was tried only when no
  response was stapled.
- An OCSP response whose signature does not verify is reported as
  `PathValidation(SignatureVerificationFailure)` rather than `Unrecognized`.
- Revocation checking logs each certificate whose status it could not determine, so a certificate
  with no revocation data to try is named in the log as well as one whose data was refused.
- The URI blocklist is logged where it will be seen: a URI added to it, and a fetch skipped because
  of it, are each logged at `warn` (an addition from a failed certificate fetch, at `error` with the
  failure) with how long the entry has left and where it is kept, and a download folder's blocklist
  is counted when the fetcher reads it. A failed CRL fetch that adds its URI was logged only at
  `debug`.
- `HttpCertificateFetcher` honors a URI blocklist entry's expiry when skipping a fetch: an expired
  entry is dropped and the URI tried again.

## [0.2.0-rc.5]

### Added
- Added dynamic path building support to certval, using code adapted from the dynamic building support
  from pittv3. The desktop and CLI versions of pittv3 have been updated to use certval's dynamic building.
  The WASM version did not change to use certval owing to the reliance on the backend service for fetching.
- `BuildAndValidate` builds and validates paths for a set of targets against the certificate
  source the caller set on the `PkiEnvironment`. `StopAt::FirstValid` stops work on a target at
  its first validated path; `StopAt::Exhausted` validates every path found. Two modes are
  provided: `run` (async, fetching between passes) and `run_local` (synchronous, a single pass
  without fetching). `run` returns a `DynamicBuildSummary` saying what the loop did and why it
  stopped; what each path concluded is told to the observer. Both, along with
  `build_and_validate`, `CertificateFetcher` and `NoFetcher`, are available in builds without
  `std`, where `run` checks revocation as `run_local` does, using local and stapled sources, and
  reports no path timings.
- The caller can customize behavior using four new traits: `BuildObserver`, `LocalBuildObserver`,
  `Stapler` and `CertificateFetcher`. The `BuildObserver` and `LocalBuildObserver` traits receive
  information about each path that is processed in the form of a `PathRecord`. This can be used to
  implement logging. `BuildObserver` is async, and can support URI checking as each path is
  validated. `LocalBuildObserver` is sync and cannot support URI checking. The `NoObserver`
  implementation has been provided when no post-processing is desired. `Stapler` can be used to
  add revocation data to a path prior to validation. `StapledRevocationData` is provided for this
  purpose. The `NoStapler` implementation is available when stapling support is not desired. The
  `CertificateFetcher` trait defines support for fetching certificates during dynamic
  certification path building. `HttpCertificateFetcher` is available under the `remote` feature
  and retrieves artifacts from the network, saving them in memory (`new`) or in a download folder
  between runs (`with_download_folder`). `NoFetcher` is provided for when fetching is not desired.
- `validate_one_path` and `validate_one_path_local` each validate one path, with trust anchor
  constraints enforced per configuration and revocation checked per configuration and available
  features. `validate_one_path` requires `std` and can check revocation status using remote
  sources when `remote` is enabled. `validate_one_path_local` is available with or without `std`
  and checks revocation status using local and stapled sources.
- `build_and_validate` provides a simple API for executing a single `BuildAndValidate` run for one target,
  returning a `BuildOutcome` with every path tried.
- `PkiEnvironment::set_certificate_source` sets the certificate source dynamic building reads and
  adds fetched certificates to, alongside any added with `add_certificate_source`;
  `certificate_source` and `take_certificate_source` read and remove it, and
  `clear_certificate_sources` clears it with the rest. Dynamic building needs the set source to be
  the only one: otherwise it makes its first pass and stops with
  `DynamicBuildStop::MultipleCertificateSources`. Path building and the certificate lookups
  (`get_paths_for_target`, `get_certificates`, `get_cert_by_name`, `get_intermediates`,
  `get_intermediates_by_skid`) consult every source, each building paths among its own
  certificates.
- `PkiEnvironment::set_certificate_source` sets a certificate source alongside any added with
  `add_certificate_source`; `certificate_source` and `take_certificate_source` read and remove it,
  and `clear_certificate_sources` clears it with the rest. Path building and the certificate
  lookups (`get_paths_for_target`, `get_certificates`, `get_cert_by_name`, `get_intermediates`,
  `get_intermediates_by_skid`) consult every source, each building paths among its own
  certificates; a non-zero `threshold` is meaningful only when one source is registered. Dynamic
  building adds what it fetches to the set source and needs it to be the only one: otherwise it
  makes its first pass and stops with `DynamicBuildStop::MultipleCertificateSources`.
- `CertSource::merge` and `CertSource::merge_cbor` add another source's certificates, compared by
  content, without its partial paths.

### Changed
- `collect_uris_from_aia_and_sia_from_ta` and `collect_uris_from_aia_and_sia_for_graph_build` now
  build without `std`.
- `MemoryCrlSource` now returns only the CRLs whose scope covers the provided certificate, using the
  same check CRL processing applies, rather than every CRL whose issuer name matches.

## [0.2.0-rc.4]

### Added
- `PS_EXCLUDED_KEYS` (`get_excluded_keys`, `set_excluded_keys`) lists SHA-256 digests of keys, as
  `key_digest` computes them from a DER `SubjectPublicKeyInfo`, that may appear on no certification
  path: `check_excluded_keys`, run by `validate_path_rfc5280` right after the validity check, fails a
  path whose trust anchor, intermediate CA or target carries one, with the new
  `PathValidationStatus::ExcludedKey`. Empty by default, which checks nothing.
- `PkiEnvironment::preload_crls` verifies, ahead of need, the CRLs the environment's CRL sources
  already hold for each registered trust anchor and CA certificate, with the checks a CRL passes on
  first use, and offers each to its source for retention in memory; nothing is fetched. It returns
  a `CrlPreloadReport`. `CrlSource::get_crl_candidates_for_issuer` (default: none) supplies those
  CRLs; `CrlSourceFolders` implements it.
- `PkiEnvironment::get_certificates` returns the certificates of every registered certificate
  source, as `get_trust_anchors` does for anchors.

### Fixed
- `CertificateListHeader` decodes a v1 CRL, whose `version` field is absent, as `Version::V1`, so a
  v1 CRL is indexed. Processing a v1 CRL still waits on an x509-cert release that accepts it.

## [0.2.0-rc.3]

### Added
- With `pqc`, `calculate_hash_rust_crypto` computes SHAKE128 and SHAKE256 (`PKIXALG_SHAKE128`,
  `PKIXALG_SHAKE256`) with RFC 8702's 256- and 512-bit outputs, the digests RFC 9814 pairs with
  SLH-DSA's SHAKE parameter sets in CMS.
- `PS_REVOCATION_CACHE_LIFETIME` bounds how long a revocation status determination is cached: until
  the earlier of the CRL or OCSP response's `nextUpdate` and its `thisUpdate` plus the lifetime, so
  a newer CRL or OCSP response on hand is consulted sooner. The default, zero, applies no bound and
  caches until `nextUpdate`, as before.
- `CertificateListHeader` decodes a CRL's issuer, dates and extensions without decoding its revoked
  certificate entries, and `get_crl_info_from_header` builds a `CrlInfo` from one.
  `CrlSourceFolders` indexes CRLs this way.
- `CrlSource::get_crl_candidates` and `CrlSource::load_crl`, with default implementations, let a
  source describe the CRLs it holds for a certificate by `CrlCandidate` (thisUpdate, nextUpdate, CRL
  number) and read one only when asked. `CrlSourceFolders` and `MemoryCrlSource` describe CRLs
  without reading or copying them.

### Changed
- `cms` 0.3.0-rc.2, `x509-ocsp` 0.3.0-rc.1 and `rsa` 0.10.0, the first stable `rsa` 0.10, which
  clears `cargo audit`'s RUSTSEC-2023-0071 report against the release candidates. `rsa` 0.10.0 puts
  PKCS #1 v1.5 behind a `pkcs1v15` feature, which certval's `rsa` feature now enables; a crate that
  depends on `rsa` alongside certval and uses PKCS #1 v1.5 enables it too.
- When several CRLs for a certificate are present, `check_revocation` and `check_revocation_local`
  try them newest first (latest thisUpdate, then highest CRL number) across every registered
  `CrlSource`, and the first that processes answers. When a newer CRL fails, for example because its
  signature does not verify, the next-newest answers, and its status may differ from what the newer
  CRL lists. CRLs that cannot cover the time of interest are not read. The revocation check on a
  delegated OCSP responder's certificate walks the same order, where it had rejected the response
  when any CRL listed the responder.

## [0.2.0-rc.2]

### Changed
- The minimum supported Rust version is 1.89.
- `cms` 0.3.0-rc.1, `rsa` 0.10.0-rc.21 and `pkcs1` 0.8.0, so that certval can be used alongside
  crates that need `cms` rc.1, such as `pkcs12` 0.2.0-rc.0 and `x509-tsp` 0.2.0-rc.0. `cms` rc.1 is
  rc.0 with documentation changes and needs `rsa` rc.20 or later; `rsa` from rc.20 needs `pkcs1`
  0.8.
- `certval::ocsp` re-exports the RustCrypto `x509-ocsp` crate, now published as 0.3.0-rc.0, in
  place of the copy of it certval carried. The types and their names are unchanged, so code that
  uses them through `certval::ocsp` still compiles; they are now the same types as `x509_ocsp`'s.

## [0.2.0-rc.1] - 2026-10-29

First published release. Versions 0.1.0 through 0.1.4 were used internally and never published to
crates.io; the entries below are retained as history. This entry describes what the library is
rather than how it changed — the commit history covers the latter.

### What certval does

Certification path building and validation for X.509 public key infrastructure, per **RFC 5280** as
augmented by **RFC 5937**, with certificate policy processing following the graph-based algorithm of
**RFC 9618**. Trust anchors may be certificates or **RFC 5914** `TrustAnchorInfo` values, so anchors
carrying constraints are honored as such. The library is `no_std`-capable at its core, with file
system, threading and network support layered on by feature.

### Feature gates

Nine, from a `no_std` core outward: `revocation` (CRL and OCSP processing for artifacts the caller
supplies), `std` (file system and multi-threaded use), `remote` (retrieval over the network, the
default alongside `webpki`), `pqc`, `webpki`, `capi`, `rsa`, `eddsa` and `sha1_sig`. RSA and Ed25519
are off by default; a build takes only the algorithms it intends to trust. `sha1_sig` admits
sha1WithRSAEncryption signatures, for certificates still in service that carry them.

### Trust anchor and certificate sources

Trust anchors and intermediate CA certificates load from folders or individual files, DER or PEM,
including PEM files holding several concatenated objects. A **CBOR store** serializes a set of CA
certificates together with the partial paths already computed for them, so a PKI is indexed once and
validated against thereafter — the arrangement that makes path building practical in an environment
with no file system or network. Anchors from the `webpki-roots` crate can instantiate a source
directly. On Windows, the `capi` feature reads Microsoft CryptoAPI system certificate stores into a
`TaSource` or `CertSource`, and offers a `CertVector` that writes back to one. Trust anchor
collisions are detected rather than silently resolved.

### Revocation

CRLs and OCSP, from whatever the deployment can reach: a folder of CRLs indexed for lookup, an
in-memory cache of CRLs already verified, artifacts stapled in by the caller, and responders queried
over the network. OCSP requests carry a nonce (**RFC 8954**), responses are tolerated a modest clock
skew so an on-demand responder is not read as answering from the future, and a responder certificate
without a `no-check` extension is itself checked. `PS_REVOCATION_MAX_AGE` bounds any artifact that
omits an explicit freshness field. Results record which mechanism settled each certificate rather
than leaving it to be inferred.

### Cryptography

Signature verification and hashing are supplied to the library as traits, so a deployment can route
them anywhere — including a hardware module: `certval-pkcs11` does exactly this. Blanket
implementations mean a plain closure still works. An optional cache avoids repeating verifications
within a run. Supported: RSA (PKCS#1 v1.5 and RSASSA-PSS), ECDSA over P-256/384/521, Ed25519, and
post-quantum **ML-DSA** (FIPS 204, including Hash ML-DSA) and **SLH-DSA** (FIPS 205, including the
pre-hash variants), plus composite ML-DSA.

### Name constraints

Directory names, `dNSName`, `rfc822Name` in its mailbox, host and domain forms, URIs and IP address
ranges — the URI and directory name forms implemented without pulling in `url` or `regex`, so they
hold in `no_std` builds too. A constraint on an `otherName`, `ediPartyName` or `registeredID` fails a
path whose certificate presents a name of that form, rather than being ignored.

### Results

Validation produces a structured result rather than a verdict and a log: the index of the
certificate that failed, the terminal explicit-policy, policy-mapping and inhibit-anyPolicy state,
the terminal name constraints, which revocation source answered, and the certificates and CRLs
involved. The status type serializes, so a caller can carry it across a process boundary — which is
how the PITTv3 browser and service frontends report.

### Hardening

Malformed input returns errors rather than panicking, including at the CBOR store boundary. Ceilings
bound the certificate store, the certificate policy pool and path length, so retrieval driven by a
certificate's own extensions cannot be made unbounded by that certificate.

### Conformance

Measured, not asserted, and both suites run in CI: **x509-limbo** at 99.44% (9,802 cases at corpus
`554528a`, 55 mismatches: issuance-rule and Web PKI checks in `webpki::`, `rfc5280::` and `rfc9881::`,
and three `crl::` cases on CRLs that break the CRL profile), and the NIST **PKITS** suite,
sections 4.1–4.14 and 4.16, run in seventeen editions — the original RSA-2048 material, a P-256
re-issue, and fifteen post-quantum re-issues.

### Deliberate limitations

- **Delta CRLs are not supported.** They are not indexed and not considered; a scope requiring one
  fails closed rather than being approximated.
- **CRLs scoped by `onlySomeReasons` are not used.** Such a CRL is discarded rather than taken as
  covering every reason, so a certificate only reason-partitioned CRLs cover is undetermined.
- **FN-DSA is not verified**, pending a FIPS 206 implementation. The identifiers are declared; the
  verification is not.
- **This is not a TLS verifier.** Web PKI-specific behavior is out of scope by design, which is what
  the `webpki::` x509-limbo mismatches above record.
- The README's **Not Supported** section lists the remaining revocation cases, among them indirect
  CRLs and CRLs verified by a key other than the one that verifies the certificate.

### OCSP types

`certval::ocsp` contains the RFC 6960 types, e.g., `OcspRequest`, `OcspResponse`, `BasicOcspResponse`.
This code was copied from the RustCrypto x509-ocsp crate v0.3.0-pre because that version is not yet on
crates.io. When it publishes, the `certval::ocsp` module will simply re-export that crate, so
code that uses the types through `certval::ocsp` will still work.

### Minimum supported Rust version

**1.88.** MSRV increases are not considered breaking changes and can happen in patch releases,
matching the policy of the RustCrypto crates this library is built on.

## [0.1.3] - 2023-07-28

- Use log macros directly, instead of a through a wrapper. The log crate is no longer optional.
- Continued move towards using owned types. Refactored some trait implementations and added new CertVector trait in support of this. Eliminated CertificationPathBuilder trait and moved get_paths_for_target to CertificateSource. CertSource and TaSource fields are no longer public.
- Implemented support for [draft-ietf-lamps-x509-policy-graph-01](https://datatracker.ietf.org/doc/html/draft-ietf-lamps-x509-policy-graph-01) as an optional policy processing implementation.
- Added a few TryFrom implementations to simplify creation of PDVTrustAnchorChoice and PDVCertificate instances.
- Added webpki feature to allow instantiating TaSource instance using trust anchors from the [webpki-roots](https://crates.io/crates/webpki-roots) crate.

## [0.1.2] - 2023-01-24

- Aligned with significant changes to the formats repo, i.e., change from no-copy to owned types.
- Add PQC support with associated pqc feature flag to turn off/on.
- Modify or temporarily comment out test cases due to artifact expiration.

## [0.1.1] - 2022-03-31

### Added
- Added initial support for determining revocation status via CRLs.
- Added initial support for determining revocation status via OCSP.
- Added set of five feature gates to offer varying levels of support, from no-std environment 
with path validation support only up through environment with std support, dynamic path building support, 
and revocation status determination support.
- Added test cases. Code coverage across certval and pittv3 (including use of some manually executed tests to augment test
cases in the repo) is roughly 90%.

### Changes
- Improved logging output.
- Reorganized library into set of six cooperating modules.
- Refactored PkiEnvironment and associated trait objects so the Sync trait is automatically derived.
- Added support for serializing/deserializing CertificationPathSettings objects. Decoupled CertificationPathSettings and
CertificationPathResults and added proc macros to generate getters/setters for CertificationPathResults.
- Aligned with changes to Rust Crypto formats library.

## [0.1.0] - 2022-01-30 

Initial release including basic path building and validation support.
