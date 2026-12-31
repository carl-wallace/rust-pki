//! `prepare_paths` over PKITS certificates: what it builds from the certificates it is given, and
//! what it leaves alone.

#![cfg(all(feature = "std", feature = "rsa"))]

use certval::*;

const TA: &[u8] = include_bytes!("examples/PKITS_data_2048/certs/TrustAnchorRootCertificate.crt");
const GOOD_CA: &[u8] = include_bytes!("examples/PKITS_data_2048/certs/GoodCACert.crt");
const GOOD_EE: &[u8] =
    include_bytes!("examples/PKITS_data_2048/certs/ValidCertificatePathTest1EE.crt");

// PKITS 4.5.1: a CA given a new key under its old name, the certificate the new key issued for the
// old one, and an end entity the old key signed.
const NEW_KEY_CA: &[u8] =
    include_bytes!("examples/PKITS_data_2048/certs/BasicSelfIssuedNewKeyCACert.crt");
const OLD_WITH_NEW: &[u8] =
    include_bytes!("examples/PKITS_data_2048/certs/BasicSelfIssuedNewKeyOldWithNewCACert.crt");
const OLD_KEY_EE: &[u8] =
    include_bytes!("examples/PKITS_data_2048/certs/ValidBasicSelfIssuedOldWithNewTest1EE.crt");

/// Inside every PKITS certificate's validity period (2010 to 2030).
const TIME_OF_INTEREST: u64 = 1_577_836_800; // 2020-01-01
/// After it.
const TOO_LATE: u64 = 2_208_988_800; // 2040-01-01

fn settings_at(time: u64) -> CertificationPathSettings {
    let mut cps = CertificationPathSettings::new();
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(time).unwrap());
    cps.set_check_revocation_status(false);
    cps
}

fn environment(anchor: &[u8]) -> PkiEnvironment {
    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    let mut tas = TaSource::new();
    tas.push(CertFile {
        filename: "anchor".to_string(),
        bytes: anchor.to_vec(),
    });
    tas.initialize().unwrap();
    pe.add_trust_anchor_source(Box::new(tas));
    pe
}

fn certificate(der: &[u8]) -> PDVCertificate {
    PDVCertificate::try_from(der).unwrap()
}

fn validates(
    pe: &PkiEnvironment,
    cps: &CertificationPathSettings,
    path: &CertificationPath,
) -> bool {
    let mut results = CertificationPathResults::new();
    pe.validate_path(pe, cps, path, &mut results).is_ok()
}

/// The pile is what a message might carry: the issuer, twice, among the root, the target itself, an
/// unrelated CA and something that is not a certificate.
#[test]
fn the_one_path_is_found_in_a_mixed_pile() {
    let pe = environment(TA);
    let cps = settings_at(TIME_OF_INTEREST);
    let pile: [&[u8]; 7] = [
        b"not a certificate",
        GOOD_EE,
        NEW_KEY_CA,
        GOOD_CA,
        TA,
        GOOD_CA,
        OLD_WITH_NEW,
    ];

    let paths = prepare_paths(&pe, &cps, &certificate(GOOD_EE), &pile).unwrap();

    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].intermediates.len(), 1);
    assert_eq!(paths[0].intermediates[0].as_bytes(), GOOD_CA);
    assert_eq!(paths[0].target.as_bytes(), GOOD_EE);
    assert!(validates(&pe, &cps, &paths[0]));
}

#[test]
fn a_target_the_anchor_issued_needs_no_certificates() {
    let pe = environment(TA);
    let cps = settings_at(TIME_OF_INTEREST);
    let none: [&[u8]; 0] = [];

    let paths = prepare_paths(&pe, &cps, &certificate(GOOD_CA), &none).unwrap();

    assert_eq!(paths.len(), 1);
    assert!(paths[0].intermediates.is_empty());
    assert!(validates(&pe, &cps, &paths[0]));
}

/// The environment holds the issuer the target needs and the caller does not pass it.
#[test]
fn the_environments_certificates_are_not_consulted() {
    let mut pe = environment(TA);
    let cps = settings_at(TIME_OF_INTEREST);
    let mut held = CertSource::new();
    held.push(CertFile {
        filename: "held".to_string(),
        bytes: GOOD_CA.to_vec(),
    });
    held.initialize(&cps).unwrap();
    held.find_all_partial_paths(&pe, &cps);
    pe.set_certificate_source(held);
    let target = certificate(GOOD_EE);

    let mut from_environment = vec![];
    pe.get_paths_for_target(
        &target,
        &mut from_environment,
        0,
        cps.get_time_of_interest(),
    )
    .unwrap();
    assert_eq!(from_environment.len(), 1, "the environment has the path");

    assert!(prepare_paths(&pe, &cps, &target, &[NEW_KEY_CA])
        .unwrap()
        .is_empty());
}

/// The anchor bears the target's issuer name but not the key that signed it, so an anchor taken by
/// name alone gives a path that fails. The rollover certificate gives the one that validates.
#[test]
fn an_anchor_given_a_new_key_under_its_name_is_reached_through_the_rollover_certificate() {
    let pe = environment(NEW_KEY_CA);
    let cps = settings_at(TIME_OF_INTEREST);
    let target = certificate(OLD_KEY_EE);

    let without = prepare_paths(&pe, &cps, &target, &[GOOD_CA]).unwrap();
    assert!(!without.iter().any(|path| validates(&pe, &cps, path)));

    let with = prepare_paths(&pe, &cps, &target, &[OLD_WITH_NEW]).unwrap();
    let valid: Vec<_> = with
        .iter()
        .filter(|path| validates(&pe, &cps, path))
        .collect();
    assert_eq!(valid.len(), 1);
    assert_eq!(valid[0].intermediates.len(), 1);
    assert_eq!(valid[0].intermediates[0].as_bytes(), OLD_WITH_NEW);
}

/// Two CAs have the target's issuer name, and nothing in the target says which key signed it. The
/// path through the one that did is found whichever comes first.
#[test]
fn every_ca_with_the_issuers_name_is_tried_for_a_target_without_a_key_identifier() {
    let pe = environment(TA);
    let cps = settings_at(TIME_OF_INTEREST);
    let through_both = [NEW_KEY_CA, OLD_WITH_NEW];
    let is_through_both = |path: &&CertificationPath| {
        path.intermediates
            .iter()
            .map(PDVCertificate::as_bytes)
            .eq(through_both)
    };

    // The target as issued has a key identifier, and this is its path.
    let paths = prepare_paths(&pe, &cps, &certificate(OLD_KEY_EE), &through_both).unwrap();
    let path = paths.iter().find(is_through_both).unwrap();
    assert!(validates(&pe, &cps, path));

    // Its authority key identifier extension is given an unassigned OID, 2.5.29.127. That breaks its
    // signature, which is not verified until a path is validated.
    const AUTHORITY_KEY_IDENTIFIER: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x23];
    let mut without = OLD_KEY_EE.to_vec();
    let at = without
        .windows(AUTHORITY_KEY_IDENTIFIER.len())
        .position(|bytes| bytes == AUTHORITY_KEY_IDENTIFIER)
        .unwrap();
    without[at + 4] = 0x7f;
    let target = certificate(&without);

    for pile in [[NEW_KEY_CA, OLD_WITH_NEW], [OLD_WITH_NEW, NEW_KEY_CA]] {
        let paths = prepare_paths(&pe, &cps, &target, &pile).unwrap();
        assert!(paths.iter().any(|path| is_through_both(&path)));
    }
}

#[test]
fn a_target_outside_the_time_of_interest_is_an_error() {
    let pe = environment(TA);
    let cps = settings_at(TOO_LATE);

    assert!(prepare_paths(&pe, &cps, &certificate(GOOD_EE), &[GOOD_CA]).is_err());
}
