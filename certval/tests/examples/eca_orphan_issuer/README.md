# eca_orphan_issuer

The certification path of the `certificateenroll.orc.com` server certificate under the Federal PKI,
for the dynamic building tests in `tests/dynamic_build.rs` that start from a pool holding the
target's issuer but not the certificates above it.

| File | Subject | Issuer | caIssuers URI |
|---|---|---|---|
| `0-ta.der` | Federal Common Policy CA G2 | (self) | — |
| `1.der` | Federal Bridge CA G4 | Federal Common Policy CA G2 | `http://repo.fpki.gov/fcpca/caCertsIssuedTofcpcag2.p7c` |
| `2.der` | DoD Interoperability Root CA 2 | Federal Bridge CA G4 | `http://repo.fpki.gov/bridge/caCertsIssuedTofbcag4.p7c` |
| `3.der` | ECA Root CA 5 | DoD Interoperability Root CA 2 | `http://crl.disa.mil/issuedto/DODINTEROPERABILITYROOTCA2_IT.p7c` |
| `4.der` | WidePoint ECA 9 | ECA Root CA 5 | `http://crl.disa.mil/issuedto/ECAROOTCA5_IT.p7c` |
| `5-target.der` | certificateenroll.orc.com | WidePoint ECA 9 | `http://crl-server.orc.com/caCerts/WIDEPOINTECA9.p7c` |

Every certificate is valid from 2026-08-27 (the target's notBefore) to 2027-05-08 (ECA Root CA 5's
notAfter). The tests pin the time of interest to 2026-12-01 and turn revocation checking off.

Collected 2026-12-22 by validating the server certificate with `pittv3` against the
`certval_stores_fpki` store and saving the path with `--results-folder`.
