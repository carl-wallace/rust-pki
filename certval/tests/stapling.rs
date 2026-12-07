// Which supplied CRL `StapledRevocationData` puts into a path. A CRL is stapled at a position only
// when it is in scope for that position's certificate and current at the time of interest, so an
// issuer-name match alone is not enough: PKITS deltaCRLCA1 publishes a complete CRL and a delta CRL
// under the same name, and only the complete one can answer for the certificates it issued.

#![cfg(feature = "revocation")]

use certval::*;

const TA: &[u8] = include_bytes!("examples/PKITS_data_2048/certs/TrustAnchorRootCertificate.crt");
const CA: &[u8] = include_bytes!("examples/PKITS_data_2048/certs/deltaCRLCA1Cert.crt");
const EE: &[u8] = include_bytes!("examples/PKITS_data_2048/certs/ValiddeltaCRLTest2EE.crt");
const BASE: &[u8] = include_bytes!("examples/PKITS_data_2048/crls/deltaCRLCA1CRL.crl");
const DELTA: &[u8] = include_bytes!("examples/PKITS_data_2048/crls/deltaCRLCA1deltaCRL.crl");

/// Trust Anchor -> deltaCRLCA1 -> ValiddeltaCRLTest2EE, with nothing stapled.
fn path() -> CertificationPath {
    let ta = PDVTrustAnchorChoice::try_from(TA).unwrap();
    let mut ca = PDVCertificate::try_from(CA).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(EE).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);
    CertificationPath::new(ta, vec![ca], ee)
}

/// A time of interest at which both CRLs are current.
fn inside_validity() -> TimeOfInterest {
    // 2012-01-01: after both thisUpdates (base 2010-01-01, delta 2011-01-01) and before their
    // nextUpdate (2030-12-31).
    TimeOfInterest::from_unix_secs(1_325_376_000).unwrap()
}

#[test]
fn the_complete_crl_is_stapled_not_a_delta_that_shares_its_issuer() {
    // The delta comes first and is the newer of the two, so matching on issuer name alone, or
    // taking the newest by thisUpdate without the scope test, would staple it.
    let mut stapler =
        StapledRevocationData::new(&[DELTA.to_vec(), BASE.to_vec()], &[], inside_validity());
    let mut path = path();
    stapler.staple(&mut path);

    // Position 0 is deltaCRLCA1, issued by the trust anchor, whose CRL was not supplied.
    assert_eq!(path.crls[0], None);
    assert_eq!(path.crls[1].as_deref(), Some(BASE));
}

#[test]
fn a_crl_issued_after_the_time_of_interest_is_not_stapled() {
    // 2005, before either CRL was issued.
    let toi = TimeOfInterest::from_unix_secs(1_104_537_600).unwrap();
    let mut stapler = StapledRevocationData::new(&[BASE.to_vec()], &[], toi);
    let mut path = path();
    stapler.staple(&mut path);

    assert_eq!(path.crls[1], None);
}

#[test]
fn a_crl_already_in_the_path_is_kept() {
    let mut stapler = StapledRevocationData::new(&[BASE.to_vec()], &[], inside_validity());
    let mut path = path();
    path.crls[1] = Some(b"already here".to_vec());
    stapler.staple(&mut path);

    assert_eq!(path.crls[1].as_deref(), Some(b"already here".as_slice()));
}
