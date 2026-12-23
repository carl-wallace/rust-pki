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

// Which supplied OCSP response is stapled: as with CRLs, only one current at the time of interest,
// and the newest of those. The amazon.com end entity's response is current 2022-03-05 to 2022-03-12;
// the others are the same response re-encoded with other thisUpdate and nextUpdate values. The
// stapler does not verify signatures, so the re-encoded ones are stapled or not on their dates
// alone.

const AMAZON_TA: &[u8] = include_bytes!("examples/amazon.com/0-ta.der");
const AMAZON_CA: &[u8] = include_bytes!("examples/amazon.com/1.der");
const AMAZON_EE: &[u8] = include_bytes!("examples/amazon.com/2-target.der");
const AMAZON_EE_OCSP: &[u8] = include_bytes!("examples/amazon.com/2-ocsp.ocspResp");

/// 2022-03-06, inside the end entity's response window.
const AMAZON_TOI: u64 = 1_646_567_209;
const DAY: u64 = 86_400;

/// DigiCert Global Root G2 -> DigiCert Global CA G2 -> *.peg.a2z.com, with nothing stapled.
fn amazon_path() -> CertificationPath {
    let ta = PDVTrustAnchorChoice::try_from(AMAZON_TA).unwrap();
    let mut ca = PDVCertificate::try_from(AMAZON_CA).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(AMAZON_EE).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);
    CertificationPath::new(ta, vec![ca], ee)
}

/// The end entity's response with its thisUpdate and nextUpdate replaced.
fn amazon_ee_ocsp_at(this_update: u64, next_update: u64) -> Vec<u8> {
    use certval::ocsp::{BasicOcspResponse, OcspGeneralizedTime, OcspResponse};
    use core::time::Duration;
    use der::asn1::{GeneralizedTime, OctetString};
    use der::{Decode, Encode};

    let at = |secs| {
        OcspGeneralizedTime(GeneralizedTime::from_unix_duration(Duration::from_secs(secs)).unwrap())
    };
    let mut response = OcspResponse::from_der(AMAZON_EE_OCSP).unwrap();
    let response_bytes = response.response_bytes.as_mut().unwrap();
    let mut basic = BasicOcspResponse::from_der(response_bytes.response.as_bytes()).unwrap();
    let single = &mut basic.tbs_response_data.responses[0];
    single.this_update = at(this_update);
    single.next_update = Some(at(next_update));
    response_bytes.response = OctetString::new(basic.to_der().unwrap()).unwrap();
    response.to_der().unwrap()
}

/// What `responses` staple at the end entity's position.
fn stapled_at_the_end_entity(responses: &[Vec<u8>]) -> Option<Vec<u8>> {
    let toi = TimeOfInterest::from_unix_secs(AMAZON_TOI).unwrap();
    let mut stapler = StapledRevocationData::new(&[], responses, toi);
    let mut path = amazon_path();
    stapler.staple(&mut path);
    assert_eq!(
        path.ocsp_responses[0], None,
        "nothing was supplied for the CA"
    );
    path.ocsp_responses[1].clone()
}

#[test]
fn a_stale_ocsp_response_does_not_shadow_a_current_one() {
    let stale = amazon_ee_ocsp_at(AMAZON_TOI - 14 * DAY, AMAZON_TOI - 7 * DAY);
    let stapled = stapled_at_the_end_entity(&[stale, AMAZON_EE_OCSP.to_vec()]);
    assert_eq!(stapled.as_deref(), Some(AMAZON_EE_OCSP));
}

#[test]
fn the_newest_current_ocsp_response_is_stapled() {
    let newer = amazon_ee_ocsp_at(AMAZON_TOI - 3_600, AMAZON_TOI + 7 * DAY);
    let stapled = stapled_at_the_end_entity(&[AMAZON_EE_OCSP.to_vec(), newer.clone()]);
    assert_eq!(stapled, Some(newer));
}

#[test]
fn ocsp_responses_outside_the_time_of_interest_are_not_stapled() {
    let stale = amazon_ee_ocsp_at(AMAZON_TOI - 14 * DAY, AMAZON_TOI - 7 * DAY);
    let future = amazon_ee_ocsp_at(AMAZON_TOI + DAY, AMAZON_TOI + 8 * DAY);
    assert_eq!(stapled_at_the_end_entity(&[stale, future]), None);
}
