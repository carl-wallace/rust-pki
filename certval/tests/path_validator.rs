//use certval::asn1::cryptographic_message_syntax2004::*;

use certval::environment::pki_environment::PkiEnvironment;
use certval::path_settings::*;
use certval::validator::path_validator::*;
use certval::*;
use der::Decode;
use x509_cert::*;

use self::certificate::{CertificateInner, Raw};

#[cfg(feature = "rustcrypto")]
#[test]
fn prehash_required() {
    let enc_ca_cert = include_bytes!("examples/prehash_ca.der");
    let ca_cert = Certificate::from_der(enc_ca_cert).unwrap();
    let enc_target_cert = include_bytes!("examples/prehash_target.der");
    match DeferDecodeSigned::from_der(enc_target_cert) {
        Ok(parts) => {
            let pe = PkiEnvironment::new();
            verify_signature_message_rust_crypto(
                &pe,
                &parts.tbs_field,
                &parts.signature,
                &parts.signature_algorithm,
                ca_cert.tbs_certificate().subject_public_key_info(),
            )
            .unwrap();
        }
        Err(_) => panic!(),
    }
}

#[cfg(feature = "rsa")]
#[test]
fn pkits_test1() {
    let der_encoded_ta = include_bytes!("examples/TrustAnchorRootCertificate.crt");
    let der_encoded_ca = include_bytes!("examples/GoodCACert.crt");
    let der_encoded_ee = include_bytes!("examples/ValidCertificatePathTest1EE.crt");

    let mut ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();
    ta.parse_extensions(EXTS_OF_INTEREST);

    let mut ta_source2 = TaSource::new();
    let der_encoded_ta2 = include_bytes!("examples/TrustAnchorRootCertificate.crt");
    ta_source2.push(CertFile {
        filename: "TrustAnchorRootCertificate.crt".to_string(),
        bytes: der_encoded_ta2.to_vec(),
    });
    ta_source2.initialize().unwrap();

    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();

    let chain = vec![ca];

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(ta_source2.clone()));

    ee.parse_extensions(EXTS_OF_INTEREST);

    let cert_path = CertificationPath::new(ta, chain, ee);

    let cps = CertificationPathSettings::new();
    let mut cpr = CertificationPathResults::new();

    let r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
    if r.is_err() {
        panic!("Failed to validate path");
    }
}

// if this test fails, the version check in check_basic_constraints should be uncommented
#[test]
fn bad_ca_cert_version() {
    let der_encoded_ca = include_bytes!("examples/bad_version_tests/GoodCACert.bad_version.crt");
    let ca_cert = Certificate::from_der(der_encoded_ca);
    if ca_cert.is_ok() {
        panic!("Successfully parsed CA cert with unsupported version where error was expected");
    }
}

// if this test fails, the version check in check_basic_constraints should be uncommented
#[test]
fn bad_ee_cert_version() {
    let der_encoded_ee =
        include_bytes!("examples/bad_version_tests/ValidCertificatePathTest1EE.bad_version.crt");
    let ee_cert = Certificate::from_der(der_encoded_ee);
    if ee_cert.is_ok() {
        panic!("Successfully parsed CA cert with unsupported version where error was expected");
    }
}

// if this test fails, the version check in check_basic_constraints should be uncommented
#[test]
fn unsupported_ca_cert_version() {
    let der_encoded_ca =
        include_bytes!("examples/bad_version_tests/GoodCACert.unsupported_version.crt");
    let ca_cert = Certificate::from_der(der_encoded_ca);
    if ca_cert.is_ok() {
        panic!("Successfully parsed CA cert with unsupported version where error was expected");
    }
}

// if this test fails, the version check in check_basic_constraints should be uncommented
#[test]
fn unsupported_ee_cert_version() {
    let der_encoded_ee = include_bytes!(
        "examples/bad_version_tests/ValidCertificatePathTest1EE.unsupported_version.crt"
    );
    let ee_cert = Certificate::from_der(der_encoded_ee);
    if ee_cert.is_ok() {
        panic!("Successfully parsed CA cert with unsupported version where error was expected");
    }
}

#[test]
fn is_trust_anchor_test() {
    let mut pe = PkiEnvironment::default();
    let ta_source = TaSource::default();
    pe.add_trust_anchor_source(Box::new(ta_source.clone()));

    let der_encoded_ta = include_bytes!("../tests/examples/TrustAnchorRootCertificate.crt");
    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();
    let r = pe.is_trust_anchor(&ta);
    assert!(r.is_err());
    assert_eq!(r.err(), Some(Error::NotFound));

    let cf = CertFile {
        bytes: der_encoded_ta.to_vec(),
        filename: "TrustAnchorRootCertificate.crt".to_string(),
    };

    let mut ta_store = TaSource::new();
    ta_store.push(cf.clone());
    ta_store.initialize().unwrap();

    pe.clear_all_callbacks();
    pe.add_trust_anchor_source(Box::new(ta_store.clone()));

    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();
    assert!(pe.is_trust_anchor(&ta).is_ok());
}

// Regression test for issue #79: get_trust_anchors must merge anchors from every registered
// source, not return only the first source's anchors.
#[test]
fn get_trust_anchors_merges_all_sources() {
    let mut pe = PkiEnvironment::default();

    let der_ta1 = include_bytes!("../tests/examples/TrustAnchorRootCertificate.crt");
    let mut src1 = TaSource::new();
    src1.push(CertFile {
        bytes: der_ta1.to_vec(),
        filename: "TrustAnchorRootCertificate.crt".to_string(),
    });
    src1.initialize().unwrap();

    let der_ta2 = include_bytes!("../tests/examples/GoodCACert.crt");
    let mut src2 = TaSource::new();
    src2.push(CertFile {
        bytes: der_ta2.to_vec(),
        filename: "GoodCACert.crt".to_string(),
    });
    src2.initialize().unwrap();

    // Each source individually exposes one anchor.
    assert_eq!(src1.get_trust_anchors().unwrap().len(), 1);
    assert_eq!(src2.get_trust_anchors().unwrap().len(), 1);

    pe.add_trust_anchor_source(Box::new(src1));
    pe.add_trust_anchor_source(Box::new(src2));

    // The environment must surface anchors from both sources (pre-#79 returned only the first).
    assert_eq!(
        pe.get_trust_anchors().len(),
        2,
        "get_trust_anchors should merge anchors from all registered sources"
    );
}

// An environment holds one certificate source, so stores are combined with `merge`, which compares
// certificates by content: the same certificate under another name is not added twice.
#[test]
fn merged_sources_answer_as_one() {
    let cps = CertificationPathSettings::default();
    let source = |name: &str, der: &[u8]| {
        let mut src = CertSource::new();
        src.push(CertFile {
            bytes: der.to_vec(),
            filename: name.to_string(),
        });
        src
    };
    let good = include_bytes!("examples/PKITS_data_2048/certs/GoodCACert.crt");
    let path_len = include_bytes!("examples/PKITS_data_2048/certs/pathLenConstraint6CACert.crt");

    let mut merged = source("GoodCACert.crt", good);
    assert_eq!(
        merged.merge(&source("pathLenConstraint6CACert.crt", path_len)),
        1
    );
    assert_eq!(merged.merge(&source("renamed-good-ca.der", good)), 0);
    merged.initialize(&cps).unwrap();

    let mut pe = PkiEnvironment::default();
    pe.set_certificate_source(merged);
    assert_eq!(pe.get_intermediates().unwrap().len(), 2);
    let skid = [
        0xAF, 0xBC, 0x85, 0xAE, 0xFE, 0x4C, 0xAE, 0xE1, 0x8D, 0x97, 0x23, 0x88, 0xC8, 0xA5, 0xB1,
        0x60, 0x0B, 0xBA, 0x4E, 0xD8,
    ];
    assert_eq!(pe.get_intermediates_by_skid(&skid).unwrap().len(), 1);

    // With no source, there is no answer.
    assert!(PkiEnvironment::default().get_intermediates().is_err());
}

// Every certificate source is consulted: the one set and each one added, in any number.
#[test]
fn set_and_added_sources_are_all_consulted() {
    let source = |name: &str| {
        let mut src = CertSource::new();
        src.push(CertFile {
            bytes: std::fs::read(format!("tests/examples/PKITS_data_2048/certs/{name}")).unwrap(),
            filename: name.to_string(),
        });
        src.initialize(&CertificationPathSettings::default())
            .unwrap();
        src
    };
    let mut pe = PkiEnvironment::default();
    pe.add_certificate_source(Box::new(source("GoodCACert.crt")));
    pe.add_certificate_source(Box::new(source("pathLenConstraint6CACert.crt")));
    assert_eq!(pe.get_intermediates().unwrap().len(), 2);
    pe.set_certificate_source(source("GoodsubCACert.crt"));
    assert_eq!(pe.get_intermediates().unwrap().len(), 3);
    assert_eq!(pe.get_certificates().len(), 3);

    // Taking the set source leaves the added ones; clearing removes them all.
    assert_eq!(
        pe.take_certificate_source().unwrap().get_buffers()[0].filename,
        "GoodsubCACert.crt"
    );
    assert_eq!(pe.get_intermediates().unwrap().len(), 2);
    pe.clear_certificate_sources();
    assert!(pe.get_intermediates().is_err());
}

// A path that needs a certificate from each of two stores: Trust Anchor -> Good CA (one store) ->
// Good subCA (the other) -> DifferentPoliciesTest4EE. Neither store's partial paths reach the target
// alone; merged and searched once, the path is found. The PKITS certificates are RSA-signed, so
// without the `rsa` feature no path verifies and the test has nothing to show.
#[cfg(feature = "rsa")]
#[test]
fn a_path_across_two_stores_is_found_once_they_are_merged() {
    let cps = CertificationPathSettings::default();
    let der = |name: &str| CertFile {
        bytes: std::fs::read(format!("tests/examples/PKITS_data_2048/certs/{name}")).unwrap(),
        filename: name.to_string(),
    };
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    let mut tas = TaSource::new();
    tas.push(der("TrustAnchorRootCertificate.crt"));
    tas.initialize().unwrap();
    pe.add_trust_anchor_source(Box::new(tas));
    let mut target =
        PDVCertificate::try_from(der("DifferentPoliciesTest4EE.crt").bytes.as_slice()).unwrap();
    target.parse_extensions(EXTS_OF_INTEREST);
    let paths_with = |pe: &mut PkiEnvironment, source: CertSource| {
        pe.set_certificate_source(source);
        let mut paths = vec![];
        let _ = pe.get_paths_for_target(&target, &mut paths, 0, cps.get_time_of_interest());
        paths.len()
    };
    let store = |pe: &PkiEnvironment, names: &[&str]| {
        let mut src = CertSource::new();
        for name in names {
            src.push(der(name));
        }
        src.initialize(&cps).unwrap();
        src.find_all_partial_paths(pe, &cps);
        src
    };

    let good_ca = store(&pe, &["GoodCACert.crt"]);
    let good_sub_ca = store(&pe, &["GoodsubCACert.crt"]);
    assert_eq!(paths_with(&mut pe, good_ca.clone()), 0);
    assert_eq!(paths_with(&mut pe, good_sub_ca.clone()), 0);

    let mut merged = good_ca;
    merged.merge(&good_sub_ca);
    merged.initialize(&cps).unwrap();
    merged.find_all_partial_paths(&pe, &cps);
    assert_eq!(paths_with(&mut pe, merged), 1);
}

#[cfg(feature = "rustcrypto")]
#[test]
fn denies_self_signed_ee() {
    // This test deliberately drives the forbid_self_signed_ee guard, which the library correctly
    // reports at ERROR. Suppress log output for the duration so the induced error does not clutter
    // otherwise-quiet test output; no assertion depends on logging.
    let _ = pretty_env_logger::try_init();
    let prev_log_level = log::max_level();
    log::set_max_level(log::LevelFilter::Off);

    let time_of_interest: TimeOfInterest = TimeOfInterest::from_unix_secs(1707264000).unwrap();
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();

    let pem_encoded_cert = include_bytes!("../tests/examples/ee_alice_ss_test.pem");
    use der::DecodePem as _;
    use der::Encode as _;
    let cert_inner = CertificateInner::<Raw>::from_pem(pem_encoded_cert).unwrap();
    let der = cert_inner.to_der().unwrap();

    // Drive the forbid_self_signed_ee guard directly with the degenerate path [anchor = alice,
    // target = alice]. Going through the builder cannot exercise it: an empty trust store yields no
    // path, and anchoring the self-signed cert to itself makes the target a trust anchor, which
    // validate_path_rfc5280 short-circuits as trusted (require_ta_store) before reaching the guard.
    // This test previously hid that dead end behind an unconditional `paths.is_empty()` early return.
    let ta = PDVTrustAnchorChoice::try_from(der.as_slice()).unwrap();
    let target = PDVCertificate::try_from(cert_inner).unwrap();
    let cert_path = CertificationPath::new(ta, CertificateChain::default(), target);

    let mut cps = CertificationPathSettings::default();
    cps.set_forbid_self_signed_ee(true);
    cps.set_require_ta_store(false);
    cps.set_time_of_interest(time_of_interest);

    // The self-signed EE must be rejected *specifically* by the forbid guard — not tolerated, and
    // not failed for some incidental reason that would mask a regression in the guard.
    let mut cpr = CertificationPathResults::new();
    let r = validate_path_rfc5280(&pe, &cps, &cert_path, &mut cpr);
    log::set_max_level(prev_log_level);
    assert!(
        matches!(
            r,
            Err(Error::PathValidation(
                PathValidationStatus::SelfSignedEndIdentity
            ))
        ),
        "expected SelfSignedEndIdentity rejection, got {r:?}"
    );
}

#[cfg(all(feature = "std", feature = "eddsa"))]
#[test]
fn wire_certchain_works() {
    use der::{DecodePem, Encode};
    let _ = pretty_env_logger::try_init();

    let time_of_interest: TimeOfInterest = TimeOfInterest::from_unix_secs(1707405529).unwrap();

    let mut pe = certval::environment::PkiEnvironment::default();
    pe.populate_5280_pki_environment();

    let mut cps = CertificationPathSettings::new();
    cps.set_time_of_interest(time_of_interest);

    // Make a TrustAnchor source
    let mut trust_anchors = TaSource::new();

    let root =
        x509_cert::Certificate::from_pem(include_bytes!("examples/wire_certchain/ta.pem")).unwrap();

    trust_anchors.push(certval::CertFile {
        filename: "TrustAnchor #1".to_string(),
        bytes: root.to_der().unwrap(),
    });

    trust_anchors.initialize().unwrap();
    pe.add_trust_anchor_source(Box::new(trust_anchors));

    // Make a Certificate source for intermediate CA certs
    let mut cert_source = CertSource::new();
    let cert = x509_cert::Certificate::from_pem(include_bytes!(
        "examples/wire_certchain/intermediate.pem"
    ))
    .unwrap();
    cert_source.push(certval::CertFile {
        filename: format!("Intermediate CA #1 [{}]", cert.tbs_certificate().subject()),
        bytes: cert.to_der().unwrap(),
    });

    cert_source.initialize(&cps).unwrap();
    cert_source.find_all_partial_paths(&pe, &cps);
    pe.set_certificate_source(cert_source);

    cps.set_require_ta_store(true);
    cps.set_forbid_self_signed_ee(true);

    let mut end_identity_cert = PDVCertificate::try_from(
        CertificateInner::<Raw>::from_pem(include_bytes!("examples/wire_certchain/ee.pem"))
            .unwrap(),
    )
    .unwrap();
    end_identity_cert.parse_extensions(EXTS_OF_INTEREST);

    let mut paths = vec![];
    pe.get_paths_for_target(&end_identity_cert, &mut paths, 0, time_of_interest)
        .unwrap();

    assert!(!paths.is_empty(), "No paths detected");

    for path in &mut paths {
        let mut cpr = CertificationPathResults::new();
        validate_path_rfc5280(&pe, &cps, path, &mut cpr).unwrap();
        let validation_status = cpr.get_validation_status().unwrap();
        assert_eq!(validation_status, PathValidationStatus::Valid);
    }
}

// RFC 5937 trust-anchor constraint provenance: when constraint enforcement is in effect and
// the trust store holds an anchor for the presented anchor's public key, the stored copy is
// authoritative. A presented anchor that matches the stored key AND constraints validates; one that
// shares the key but carries different constraints is rejected with TrustAnchorConstraintsMismatch.

/// Success path: the path's trust anchor is byte-identical to the store's copy, so enforcement lets
/// it through and the path validates (mirrors `pkits_test1` with enforcement enabled).
#[cfg(feature = "rsa")]
#[test]
fn enforce_ta_constraints_accepts_matching_store_anchor() {
    let der_encoded_ta = include_bytes!("examples/TrustAnchorRootCertificate.crt");
    let der_encoded_ca = include_bytes!("examples/GoodCACert.crt");
    let der_encoded_ee = include_bytes!("examples/ValidCertificatePathTest1EE.crt");

    let mut ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();
    ta.parse_extensions(EXTS_OF_INTEREST);

    let mut ta_source = TaSource::new();
    ta_source.push(CertFile {
        filename: "TrustAnchorRootCertificate.crt".to_string(),
        bytes: der_encoded_ta.to_vec(),
    });
    ta_source.initialize().unwrap();

    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(ta_source.clone()));

    let cert_path = CertificationPath::new(ta, vec![ca], ee);

    let mut cps = CertificationPathSettings::new();
    cps.set_enforce_trust_anchor_constraints(true);
    let mut cpr = CertificationPathResults::new();

    let r = validate_path_rfc5280(&pe, &cps, &cert_path, &mut cpr);
    assert!(r.is_ok(), "expected success, got {r:?}");
}

/// Failure path: the store holds the root as a bare Certificate (no CertPathControls); the path
/// presents a TrustAnchorInfo with the SAME public key but different constraints. With enforcement
/// in effect the validator detects the mismatch. `require_ta_store` is left off so the constraint-
/// provenance check is exercised in isolation from the membership check.
#[cfg(feature = "rsa")]
#[test]
fn enforce_ta_constraints_rejects_same_key_different_constraints() {
    use der::asn1::OctetString;
    use x509_cert::anchor::{CertPathControls, TrustAnchorChoice, TrustAnchorInfo};

    let der_encoded_ta = include_bytes!("examples/TrustAnchorRootCertificate.crt");
    let der_encoded_ca = include_bytes!("examples/GoodCACert.crt");
    let der_encoded_ee = include_bytes!("examples/ValidCertificatePathTest1EE.crt");

    // Store holds the root cert in Certificate form (no TA constraints).
    let mut ta_source = TaSource::new();
    ta_source.push(CertFile {
        filename: "TrustAnchorRootCertificate.crt".to_string(),
        bytes: der_encoded_ta.to_vec(),
    });
    ta_source.initialize().unwrap();

    // Build a TrustAnchorInfo sharing the root's public key but carrying a different constraint set
    // (a path-length constraint the stored bare-cert anchor does not have).
    let root = Certificate::from_der(der_encoded_ta).unwrap();
    let cp: CertPathControls<Raw> = CertPathControls {
        ta_name: root.tbs_certificate().subject().clone(),
        certificate: None,
        policy_set: None,
        policy_flags: None,
        name_constr: None,
        path_len_constraint: Some(0),
    };
    // key_id = the SKID the store indexes TrustAnchorRootCertificate.crt under, so the O(1)
    // get_trust_anchor_by_hex_skid lookup in the validator resolves to the stored anchor (this is
    // also the realistic case: an anchor reuses the real SKID to be recognized).
    let root_skid: [u8; 20] = [
        0xE4, 0x7D, 0x5F, 0xD1, 0x5C, 0x95, 0x86, 0x08, 0x2C, 0x05, 0xAE, 0xBE, 0x75, 0xB6, 0x65,
        0xA7, 0xD9, 0x5D, 0xA8, 0x66,
    ];
    let tai: TrustAnchorInfo<Raw> = TrustAnchorInfo {
        version: Default::default(),
        pub_key: root.tbs_certificate().subject_public_key_info().clone(),
        key_id: OctetString::new(root_skid.to_vec()).unwrap(),
        ta_title: None,
        cert_path: Some(cp),
        extensions: None,
        ta_title_lang_tag: None,
    };
    let tac: TrustAnchorChoice<Raw> = TrustAnchorChoice::TaInfo(tai);
    let mut presented = PDVTrustAnchorChoice::try_from(tac).unwrap();
    presented.parse_extensions(EXTS_OF_INTEREST);

    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(ta_source.clone()));

    let cert_path = CertificationPath::new(presented, vec![ca], ee);

    let mut cps = CertificationPathSettings::new();
    cps.set_enforce_trust_anchor_constraints(true);
    cps.set_require_ta_store(false);
    // The hand-built TrustAnchorInfo has no validity dates, so skip TA-validity enforcement; the
    // constraint-provenance check is what this test exercises.
    cps.set_enforce_trust_anchor_validity(false);
    let mut cpr = CertificationPathResults::new();

    let r = validate_path_rfc5280(&pe, &cps, &cert_path, &mut cpr);
    assert_eq!(
        r.err(),
        Some(Error::PathValidation(
            PathValidationStatus::TrustAnchorConstraintsMismatch
        )),
        "expected TrustAnchorConstraintsMismatch"
    );
}

// A subject key identifier shared by two trust anchors with different public keys is ambiguous:
// the PkiEnvironment poisons that SKID and refuses trust-anchor lookups keyed on it, so neither
// anchor can be used. A store without the collision resolves normally, and a same-key duplicate
// under the same SKID is benign and still resolves.
#[cfg(feature = "rsa")]
#[test]
fn colliding_skid_different_keys_is_refused() {
    use der::asn1::OctetString;
    use der::Encode;
    use x509_cert::anchor::{TrustAnchorChoice, TrustAnchorInfo};

    // This test deliberately induces a SKID collision, which the library correctly reports at ERROR.
    // Suppress log output for the duration so the induced error does not clutter otherwise-quiet test
    // output; no assertion depends on logging. Install the logger first (idempotent) so a sibling
    // test's parallel try_init cannot reset the max level back after this one lowers it.
    let _ = pretty_env_logger::try_init();
    let prev_log_level = log::max_level();
    log::set_max_level(log::LevelFilter::Off);

    let der_root = include_bytes!("examples/TrustAnchorRootCertificate.crt");
    let der_other = include_bytes!("examples/GoodCACert.crt");
    let root = Certificate::from_der(der_root).unwrap();
    let other = Certificate::from_der(der_other).unwrap();

    // The SKID TrustAnchorRootCertificate.crt is indexed under.
    let root_skid: [u8; 20] = [
        0xE4, 0x7D, 0x5F, 0xD1, 0x5C, 0x95, 0x86, 0x08, 0x2C, 0x05, 0xAE, 0xBE, 0x75, 0xB6, 0x65,
        0xA7, 0xD9, 0x5D, 0xA8, 0x66,
    ];
    let root_skid_hex = buffer_to_hex(&root_skid);

    // A TaInfo trust anchor reusing root_skid as its key_id, carrying the given public key, as a DER
    // buffer a TaSource can parse.
    let make_tainfo = |spki: spki::SubjectPublicKeyInfoOwned| -> Vec<u8> {
        let tai: TrustAnchorInfo<Raw> = TrustAnchorInfo {
            version: Default::default(),
            pub_key: spki,
            key_id: OctetString::new(root_skid.to_vec()).unwrap(),
            ta_title: None,
            cert_path: None,
            extensions: None,
            ta_title_lang_tag: None,
        };
        TrustAnchorChoice::TaInfo(tai).to_der().unwrap()
    };

    let mut src_root = TaSource::new();
    src_root.push(CertFile {
        filename: "root".to_string(),
        bytes: der_root.to_vec(),
    });
    src_root.initialize().unwrap();

    let mut root_ta = PDVTrustAnchorChoice::try_from(der_root.as_slice()).unwrap();
    root_ta.parse_extensions(EXTS_OF_INTEREST);

    // Baseline: no collision, so the root resolves by its SKID and is recognized as a trust anchor.
    {
        let mut pe = PkiEnvironment::new();
        pe.add_trust_anchor_source(Box::new(src_root.clone()));
        assert!(pe.get_trust_anchor_by_hex_skid(&root_skid_hex).is_ok());
        assert!(pe.is_trust_anchor(&root_ta).is_ok());
    }

    // Collision: a second anchor reuses the SKID with a different key -> the SKID is poisoned.
    let mut src_collide = TaSource::new();
    src_collide.push(CertFile {
        filename: "collide".to_string(),
        bytes: make_tainfo(other.tbs_certificate().subject_public_key_info().clone()),
    });
    src_collide.initialize().unwrap();
    assert_eq!(
        src_collide.get_trust_anchors().unwrap().len(),
        1,
        "the TaInfo buffer should have parsed into a trust anchor"
    );
    {
        let mut pe = PkiEnvironment::new();
        pe.add_trust_anchor_source(Box::new(src_root.clone()));
        pe.add_trust_anchor_source(Box::new(src_collide.clone()));
        assert!(
            pe.get_trust_anchor_by_hex_skid(&root_skid_hex).is_err(),
            "an ambiguous SKID must not resolve to a trust anchor"
        );
        assert!(
            pe.is_trust_anchor(&root_ta).is_err(),
            "a cert bearing the ambiguous SKID must not be accepted as a trust anchor"
        );
    }

    // Same key reused under the same SKID is a benign duplicate, not a collision -> still resolves.
    let mut src_dup = TaSource::new();
    src_dup.push(CertFile {
        filename: "dup".to_string(),
        bytes: make_tainfo(root.tbs_certificate().subject_public_key_info().clone()),
    });
    src_dup.initialize().unwrap();
    {
        let mut pe = PkiEnvironment::new();
        pe.add_trust_anchor_source(Box::new(src_root.clone()));
        pe.add_trust_anchor_source(Box::new(src_dup.clone()));
        assert!(
            pe.get_trust_anchor_by_hex_skid(&root_skid_hex).is_ok(),
            "a same-key duplicate SKID is benign and must still resolve"
        );
    }

    log::set_max_level(prev_log_level);
}

/// A target certificate that is itself a trust anchor is accepted without the checks that follow,
/// and that acceptance has to be recorded in the results. Returning success while leaving the
/// status unset reads downstream as a path that was neither valid nor invalid, which a caller that
/// rolls paths up into a verdict for the target reports as a failure — the opposite of what
/// happened. Reproduces validating a root certificate against a store that holds it.
#[test]
fn target_that_is_a_trust_anchor_records_valid() {
    let der = include_bytes!("examples/PKITS_data_p256/certs/TrustAnchorRootCertificate.crt");

    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();

    let mut ta_store = TaSource::new();
    ta_store.push(CertFile {
        filename: "TrustAnchorRootCertificate.crt".to_string(),
        bytes: der.to_vec(),
    });
    ta_store.initialize().unwrap();
    pe.add_trust_anchor_source(Box::new(ta_store));

    let ta = PDVTrustAnchorChoice::try_from(der.as_slice()).unwrap();
    let mut target =
        PDVCertificate::try_from(CertificateInner::<Raw>::from_der(der.as_slice()).unwrap())
            .unwrap();
    target.parse_extensions(EXTS_OF_INTEREST);
    let path = CertificationPath::new(ta, CertificateChain::default(), target);

    let mut cps = CertificationPathSettings::default();
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1648039783).unwrap());
    // The short-circuit under test is reached only when the trust store is consulted, which is the
    // default; stating it here keeps the test honest if that default ever changes.
    assert!(cps.get_require_ta_store());

    let mut cpr = CertificationPathResults::new();
    validate_path_rfc5280(&pe, &cps, &path, &mut cpr).unwrap();
    assert_eq!(
        Some(PathValidationStatus::Valid),
        cpr.get_validation_status(),
        "acceptance as a trust anchor must be recorded as a status, not only returned"
    );
}

/// A results object reads `NotYetValidated` until validation records a verdict, and validation
/// resets it on entry: a path that fails at a check recording no status of its own reads as not
/// validated, not as the `Valid` an earlier path left in a reused results object.
#[test]
fn a_failure_without_its_own_status_reads_as_not_yet_validated() {
    let der = include_bytes!("examples/PKITS_data_p256/certs/TrustAnchorRootCertificate.crt");
    let ta = PDVTrustAnchorChoice::try_from(der.as_slice()).unwrap();
    let mut target =
        PDVCertificate::try_from(CertificateInner::<Raw>::from_der(der.as_slice()).unwrap())
            .unwrap();
    target.parse_extensions(EXTS_OF_INTEREST);
    let path = CertificationPath::new(ta, CertificateChain::default(), target);

    let mut cps = CertificationPathSettings::default();
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1648039783).unwrap());

    let mut cpr = CertificationPathResults::new();
    assert_eq!(
        Some(PathValidationStatus::NotYetValidated),
        cpr.get_validation_status()
    );

    // Valid against a store holding the anchor.
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    let mut ta_store = TaSource::new();
    ta_store.push(CertFile {
        filename: "TrustAnchorRootCertificate.crt".to_string(),
        bytes: der.to_vec(),
    });
    ta_store.initialize().unwrap();
    pe.add_trust_anchor_source(Box::new(ta_store));
    validate_path_rfc5280(&pe, &cps, &path, &mut cpr).unwrap();
    assert_eq!(
        Some(PathValidationStatus::Valid),
        cpr.get_validation_status()
    );

    // The same results object, against an environment with no anchors: the MissingTrustAnchor
    // return records no status of its own.
    let mut empty = PkiEnvironment::default();
    empty.populate_5280_pki_environment();
    assert_eq!(
        Err(Error::PathValidation(
            PathValidationStatus::MissingTrustAnchor
        )),
        validate_path_rfc5280(&empty, &cps, &path, &mut cpr)
    );
    assert_eq!(
        Some(PathValidationStatus::NotYetValidated),
        cpr.get_validation_status()
    );
}

/// A key identified as id-RSASSA-PSS is restricted to RSASSA-PSS (RFC 4055), so the environment
/// refuses a PKCS#1 v1.5 signature made with it, whatever callback would have verified it.
#[cfg(feature = "rsa")]
#[test]
fn a_pss_key_does_not_verify_a_pkcs1_v15_signature() {
    use const_oid::db::rfc5912::ID_RSASSA_PSS;

    let ta = CertificateInner::<Raw>::from_der(include_bytes!(
        "examples/PKITS_data_2048/certs/TrustAnchorRootCertificate.crt"
    ))
    .unwrap();
    let ca_der = include_bytes!("examples/PKITS_data_2048/certs/GoodCACert.crt");
    let ca = CertificateInner::<Raw>::from_der(ca_der).unwrap();
    let tbs = DeferDecodeSigned::from_der(ca_der).unwrap().tbs_field;

    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    let verify = |spki| {
        pe.verify_signature_message(
            &pe,
            &tbs,
            ca.signature(),
            ca.tbs_certificate().signature(),
            spki,
        )
    };

    let spki = ta.tbs_certificate().subject_public_key_info().clone();
    assert_eq!(Ok(()), verify(&spki));

    let mut pss_spki = spki.clone();
    pss_spki.algorithm.oid = ID_RSASSA_PSS;
    pss_spki.algorithm.parameters = None;
    assert_eq!(
        Err(Error::PathValidation(
            PathValidationStatus::SignatureVerificationFailure
        )),
        verify(&pss_spki)
    );
}

/// The anchor and both certificates in the PKITS good path carry 2048-bit RSA keys, so the path
/// validates at the 2048-bit default and fails at a 3072-bit minimum, at the anchor, whose key is
/// checked first. A minimum of 0 turns the check off.
#[cfg(feature = "rsa")]
#[test]
fn rsa_key_shorter_than_the_minimum_fails_the_path() {
    let mut ta = PDVTrustAnchorChoice::try_from(
        include_bytes!("examples/TrustAnchorRootCertificate.crt").as_slice(),
    )
    .unwrap();
    ta.parse_extensions(EXTS_OF_INTEREST);
    let mut ca =
        PDVCertificate::try_from(include_bytes!("examples/GoodCACert.crt").as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(
        include_bytes!("examples/ValidCertificatePathTest1EE.crt").as_slice(),
    )
    .unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);
    let cert_path = CertificationPath::new(ta, vec![ca], ee);

    let mut ta_store = TaSource::new();
    ta_store.push(CertFile {
        filename: "TrustAnchorRootCertificate.crt".to_string(),
        bytes: include_bytes!("examples/TrustAnchorRootCertificate.crt").to_vec(),
    });
    ta_store.initialize().unwrap();
    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(ta_store));

    let validate = |min: Option<u16>| {
        let mut cps = CertificationPathSettings::new();
        if let Some(min) = min {
            cps.set_min_rsa_modulus_bits(min);
        }
        let mut cpr = CertificationPathResults::new();
        let r = validate_path_rfc5280(&pe, &cps, &cert_path, &mut cpr);
        (r, cpr)
    };

    let (r, _) = validate(None);
    assert!(r.is_ok(), "2048-bit keys meet the default minimum: {r:?}");

    let (r, cpr) = validate(Some(3072));
    assert!(matches!(
        r,
        Err(Error::PathValidation(
            PathValidationStatus::InsufficientKeySize
        ))
    ));
    assert_eq!(
        cpr.get_failure_index(),
        Some(0),
        "the anchor's key fails first"
    );

    let (r, _) = validate(Some(0));
    assert!(r.is_ok(), "a minimum of 0 checks nothing: {r:?}");
}

/// An excluded key fails the path wherever it sits: at the anchor (index 0), at the CA (1) or at
/// the target (2). The digest is matched without regard to case, and a digest of a key not on the
/// path changes nothing. key_digest agrees with OpenSSL's SHA-256 of the anchor's DER
/// SubjectPublicKeyInfo.
#[cfg(feature = "rsa")]
#[test]
fn excluded_key_fails_the_path_wherever_it_sits() {
    let mut ta = PDVTrustAnchorChoice::try_from(
        include_bytes!("examples/TrustAnchorRootCertificate.crt").as_slice(),
    )
    .unwrap();
    ta.parse_extensions(EXTS_OF_INTEREST);
    let mut ca =
        PDVCertificate::try_from(include_bytes!("examples/GoodCACert.crt").as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(
        include_bytes!("examples/ValidCertificatePathTest1EE.crt").as_slice(),
    )
    .unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);

    let anchor_digest =
        key_digest(get_subject_public_key_info_from_trust_anchor(ta.decoded())).unwrap();
    assert_eq!(
        anchor_digest,
        "82938BD482352907407F8DCEB6BCBD9DAF192AC8EF2333EE1365E0B4C2BA990F"
    );
    let ca_digest = key_digest(ca.decoded().tbs_certificate().subject_public_key_info()).unwrap();
    let ee_digest = key_digest(ee.decoded().tbs_certificate().subject_public_key_info()).unwrap();
    let cert_path = CertificationPath::new(ta, vec![ca], ee);

    let mut ta_store = TaSource::new();
    ta_store.push(CertFile {
        filename: "TrustAnchorRootCertificate.crt".to_string(),
        bytes: include_bytes!("examples/TrustAnchorRootCertificate.crt").to_vec(),
    });
    ta_store.initialize().unwrap();
    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(ta_store));

    let validate = |excluded: Vec<String>| {
        let mut cps = CertificationPathSettings::new();
        cps.set_excluded_keys(excluded);
        let mut cpr = CertificationPathResults::new();
        let r = validate_path_rfc5280(&pe, &cps, &cert_path, &mut cpr);
        (r, cpr)
    };

    let (r, _) = validate(vec![]);
    assert!(r.is_ok(), "nothing excluded: {r:?}");
    let unrelated = "00".repeat(32);
    let (r, _) = validate(vec![unrelated]);
    assert!(r.is_ok(), "a key not on the path: {r:?}");

    for (digest, index) in [
        (anchor_digest.to_lowercase(), 0),
        (ca_digest, 1),
        (ee_digest, 2),
    ] {
        let (r, cpr) = validate(vec![digest]);
        assert!(matches!(
            r,
            Err(Error::PathValidation(PathValidationStatus::ExcludedKey))
        ));
        assert_eq!(
            cpr.get_validation_status(),
            Some(PathValidationStatus::ExcludedKey)
        );
        assert_eq!(cpr.get_failure_index(), Some(index));
    }
}

/// The PKITS good path is signed with sha256WithRSAEncryption throughout. With that algorithm
/// permitted, or no list at all, or an empty one, the path validates; with only ML-DSA-65
/// permitted it fails at the first signed certificate, the CA.
#[cfg(feature = "rsa")]
#[test]
fn signature_algorithm_not_permitted_fails_the_path() {
    let mut ta = PDVTrustAnchorChoice::try_from(
        include_bytes!("examples/TrustAnchorRootCertificate.crt").as_slice(),
    )
    .unwrap();
    ta.parse_extensions(EXTS_OF_INTEREST);
    let mut ca =
        PDVCertificate::try_from(include_bytes!("examples/GoodCACert.crt").as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(
        include_bytes!("examples/ValidCertificatePathTest1EE.crt").as_slice(),
    )
    .unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);
    let cert_path = CertificationPath::new(ta, vec![ca], ee);

    let mut ta_store = TaSource::new();
    ta_store.push(CertFile {
        filename: "TrustAnchorRootCertificate.crt".to_string(),
        bytes: include_bytes!("examples/TrustAnchorRootCertificate.crt").to_vec(),
    });
    ta_store.initialize().unwrap();
    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(ta_store));

    let validate = |permitted: Option<&[&str]>| {
        let mut cps = CertificationPathSettings::new();
        if let Some(permitted) = permitted {
            cps.set_permitted_signature_algorithms(
                permitted.iter().map(|s| s.to_string()).collect(),
            );
        }
        let mut cpr = CertificationPathResults::new();
        let r = validate_path_rfc5280(&pe, &cps, &cert_path, &mut cpr);
        (r, cpr)
    };
    let sha256_with_rsa = "1.2.840.113549.1.1.11";
    let ml_dsa_65 = "2.16.840.1.101.3.4.3.18";

    let (r, _) = validate(None);
    assert!(r.is_ok(), "no list leaves algorithms unconstrained: {r:?}");

    let (r, _) = validate(Some(&[]));
    assert!(
        r.is_ok(),
        "an empty list leaves algorithms unconstrained: {r:?}"
    );

    let (r, _) = validate(Some(&[ml_dsa_65, sha256_with_rsa]));
    assert!(r.is_ok(), "a listed algorithm is permitted: {r:?}");

    let (r, cpr) = validate(Some(&[ml_dsa_65]));
    assert!(matches!(
        r,
        Err(Error::PathValidation(PathValidationStatus::ProhibitedAlg))
    ));
    assert_eq!(cpr.get_failure_index(), Some(1), "the CA is checked first");
}
