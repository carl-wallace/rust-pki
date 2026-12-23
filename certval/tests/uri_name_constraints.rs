//! URI name constraints require a DNS host (RFC 5280 section 4.2.1.10).
//!
//! When any URI constraint applies, a URI without an authority holding a fully qualified DNS host
//! name is rejected. This holds for excluded subtrees alone, and an IP literal does not count as a
//! host name. A later "://" is part of the URI payload and cannot supply an authority for the outer
//! URI (RFC 3986 section 3). An unconstrained URI is left alone.
//!
//! Fixtures are described in `examples/name_constraints_chains/README.md`.

use certval::*;
use der::asn1::Ia5String;
use x509_cert::ext::pkix::constraints::name::GeneralSubtree;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;

const NOT_DNS_HOSTS: [&str; 4] = [
    "urn:example:test",
    "https://192.0.2.1/info",
    "https://[2001:db8::1]/info",
    "urn:example:https://b.example/",
];

fn uri_subtree(base: &str) -> GeneralSubtree {
    GeneralSubtree {
        base: GeneralName::UniformResourceIdentifier(Ia5String::new(base).unwrap()),
        minimum: 0,
        maximum: None,
    }
}

fn uri_san(uri: &str) -> SubjectAltName {
    SubjectAltName(vec![GeneralName::UniformResourceIdentifier(
        Ia5String::new(uri).unwrap(),
    )])
}

#[test]
fn constrained_uris_require_a_dns_authority() {
    let excluded = NameConstraintsSet {
        uniform_resource_identifier: vec![uri_subtree("a.example")],
        ..Default::default()
    };
    let permitted = NameConstraintsSet {
        uniform_resource_identifier: vec![uri_subtree("b.example")],
        ..Default::default()
    };
    let open = NameConstraintsSet::default();
    let good = uri_san("https://user@B.example:8443/p");
    assert!(permitted.san_within_permitted_subtrees(&Some(&good)));
    assert!(!excluded.san_within_excluded_subtrees(&Some(&good)));

    for value in NOT_DNS_HOSTS {
        let san = uri_san(value);
        assert!(open.san_within_permitted_subtrees(&Some(&san)), "{value}");
        assert!(!open.san_within_excluded_subtrees(&Some(&san)), "{value}");
        assert!(
            !permitted.san_within_permitted_subtrees(&Some(&san)),
            "{value}"
        );
        assert!(
            excluded.san_within_excluded_subtrees(&Some(&san)),
            "{value}"
        );
    }
}

#[cfg(feature = "rustcrypto")]
mod signed_chains {
    use certval::*;

    // 2027-01-01T00:00:00Z, within every fixture's validity window.
    const TOI: u64 = 1_798_761_600;

    const ROOT: &[u8] = include_bytes!("examples/name_constraints_chains/root-open.der");
    const CA_OPEN: &[u8] = include_bytes!("examples/name_constraints_chains/ca-open.der");
    const CA_EXCEPT_A: &[u8] =
        include_bytes!("examples/name_constraints_chains/ca-uri-except-a.der");
    const CA_PERMIT_B: &[u8] = include_bytes!("examples/name_constraints_chains/ca-uri-b.der");
    const LEAF_A: &[u8] = include_bytes!("examples/name_constraints_chains/leaf-uri-a.der");
    const LEAF_B: &[u8] = include_bytes!("examples/name_constraints_chains/leaf-uri-b.der");
    const LEAF_URN: &[u8] = include_bytes!("examples/name_constraints_chains/leaf-uri-urn.der");
    const LEAF_V4: &[u8] = include_bytes!("examples/name_constraints_chains/leaf-uri-v4.der");
    const LEAF_V6: &[u8] = include_bytes!("examples/name_constraints_chains/leaf-uri-v6.der");
    const LEAF_OPAQUE: &[u8] =
        include_bytes!("examples/name_constraints_chains/leaf-uri-opaque.der");

    /// Validates root -> `ca` -> `target`, returning true for a valid path and false for a name
    /// constraints violation at the target. Any other outcome fails the test.
    fn validate(ca: &[u8], target: &[u8]) -> bool {
        let mut store = TaSource::new();
        store.push(CertFile {
            filename: "root.der".into(),
            bytes: ROOT.into(),
        });
        store.initialize().unwrap();
        let mut pe = PkiEnvironment::new();
        pe.populate_5280_pki_environment();
        pe.add_trust_anchor_source(Box::new(store));

        let mut cps = CertificationPathSettings::new();
        cps.set_require_ta_store(true);
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(TOI).unwrap());
        cps.set_check_revocation_status(false);

        let path = CertificationPath::new(
            PDVTrustAnchorChoice::try_from(ROOT).unwrap(),
            vec![PDVCertificate::try_from(ca).unwrap()],
            PDVCertificate::try_from(target).unwrap(),
        );
        let (_, report, result) = validate_one_path_local(&pe, &cps, &path);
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

    #[test]
    fn a_uri_constraint_requires_a_dns_authority() {
        // Controls: an unconstrained URN is fine, and the exclusion works on DNS hosts.
        assert!(validate(CA_OPEN, LEAF_URN));
        assert!(!validate(CA_EXCEPT_A, LEAF_A));
        assert!(validate(CA_EXCEPT_A, LEAF_B));

        let observed = [
            validate(CA_EXCEPT_A, LEAF_URN),
            validate(CA_EXCEPT_A, LEAF_V4),
            validate(CA_EXCEPT_A, LEAF_V6),
            validate(CA_PERMIT_B, LEAF_OPAQUE),
        ];
        assert_eq!(observed, [false; 4], "URN, IPv4, IPv6 and embedded URL");
    }
}
