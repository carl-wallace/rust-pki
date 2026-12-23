//! Trust anchor permitted subtrees that do not overlap the caller's (RFC 5937 section 3.2).
//!
//! With trust anchor constraint enforcement on, initial-permitted-subtrees is the intersection of
//! the anchor's permitted subtrees and the caller's. When the two are disjoint for a name form, the
//! intersection permits no names of that form. It leaves a certificate without that form alone.
//!
//! The anchor in these chains permits only `b.example.test`, the intermediate is unconstrained, and
//! the caller permits only `a.example.test`. Fixtures are described in
//! `examples/name_constraints_chains/README.md`.
#![cfg(feature = "rustcrypto")]

use std::collections::BTreeMap;

use certval::*;
use der::asn1::Ia5String;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;

// 2027-01-01T00:00:00Z, within every fixture's validity window.
const TOI: u64 = 1_798_761_600;

const ROOT: &[u8] = include_bytes!("examples/name_constraints_chains/root-dns-b.der");
const CA: &[u8] = include_bytes!("examples/name_constraints_chains/ca-open.der");
const LEAF_A: &[u8] = include_bytes!("examples/name_constraints_chains/leaf-dns-a.der");
const LEAF_B: &[u8] = include_bytes!("examples/name_constraints_chains/leaf-dns-b.der");
const LEAF_NONE: &[u8] = include_bytes!("examples/name_constraints_chains/leaf-none.der");

/// Validates root -> intermediate -> target, returning true for a valid path and false for a name
/// constraints violation at the target. Any other outcome fails the test.
fn validate(target: &[u8], cps: &CertificationPathSettings) -> bool {
    let mut store = TaSource::new();
    store.push(CertFile {
        filename: "root.der".into(),
        bytes: ROOT.into(),
    });
    store.initialize().unwrap();
    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(store));

    let path = CertificationPath::new(
        PDVTrustAnchorChoice::try_from(ROOT).unwrap(),
        vec![PDVCertificate::try_from(CA).unwrap()],
        PDVCertificate::try_from(target).unwrap(),
    );
    let (_, report, result) = validate_one_path_local(&pe, cps, &path);
    match result {
        Ok(()) => {
            assert_eq!(
                report.get_validation_status(),
                Some(PathValidationStatus::Valid)
            );
            true
        }
        Err(Error::PathValidation(PathValidationStatus::NameConstraintsViolation)) => {
            assert_eq!(report.get_failure_index(), Some(2));
            false
        }
        err => panic!("unrelated error {err:?}"),
    }
}

fn settings() -> CertificationPathSettings {
    let mut cps = CertificationPathSettings::new();
    cps.set_require_ta_store(true);
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(TOI).unwrap());
    cps.set_check_revocation_status(false);
    cps.set_enforce_trust_anchor_constraints(true);
    cps
}

fn permit_a(cps: &mut CertificationPathSettings) {
    cps.set_initial_permitted_subtrees(NameConstraintsSettings {
        dns_name: Some(vec!["a.example.test".into()]),
        ..Default::default()
    });
}

#[test]
fn adding_a_caller_permission_cannot_reverse_an_anchor_denial() {
    let mut cps = settings();
    // The same chain is rejected under the anchor alone.
    assert!(!validate(LEAF_A, &cps));
    assert!(validate(LEAF_B, &cps));
    permit_a(&mut cps);
    // No dNSName is still fine. A disagrees with the anchor and B with the caller.
    assert!(validate(LEAF_NONE, &cps));
    assert!(!validate(LEAF_B, &cps));
    assert!(
        !validate(LEAF_A, &cps),
        "the same chain became valid after tightening"
    );
}

#[test]
fn a_second_fold_does_not_reopen_an_empty_intersection() {
    let mut cps = settings();
    permit_a(&mut cps);
    let ta = PDVTrustAnchorChoice::try_from(ROOT).unwrap();

    let effective = enforce_trust_anchor_constraints(&cps, &ta).unwrap();
    let permitted = effective
        .get_initial_permitted_subtrees_with_default_as_set(&mut BTreeMap::new())
        .unwrap();
    assert!(permitted.dns_name_null);
    for name in [
        "www.a.example.test",
        "www.b.example.test",
        "www.c.example.test",
    ] {
        let san = SubjectAltName(vec![GeneralName::DnsName(Ia5String::new(name).unwrap())]);
        assert!(
            !permitted.san_within_permitted_subtrees(&Some(&san)),
            "{name}"
        );
    }
    // Only this form is empty. A path without dNSName may still validate.
    let mail = SubjectAltName(vec![GeneralName::Rfc822Name(
        Ia5String::new("user@a.example.test").unwrap(),
    )]);
    assert!(permitted.san_within_permitted_subtrees(&Some(&mail)));
    assert!(permitted.san_within_permitted_subtrees(&None));

    // A second fold must not reopen the empty set.
    let again = enforce_trust_anchor_constraints(&effective, &ta).unwrap();
    assert!(
        again
            .get_initial_permitted_subtrees_with_default_as_set(&mut BTreeMap::new())
            .unwrap()
            .dns_name_null
    );
}
