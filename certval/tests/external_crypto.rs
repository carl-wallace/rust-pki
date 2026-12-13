//! The path validator remains usable when crypto callbacks come from the application.

#![cfg(not(feature = "rustcrypto"))]

use certval::*;
use der::{asn1::BitString, Decode};
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use x509_cert::Certificate;

fn verify_fixture(pe: &PkiEnvironment) -> certval::Result<()> {
    let bytes = include_bytes!("examples/PKITS_data_p256/certs/TrustAnchorRootCertificate.crt");
    let cert = Certificate::from_der(bytes).unwrap();
    let signed = DeferDecodeSigned::from_der(bytes).unwrap();
    pe.verify_signature_message(
        pe,
        &signed.tbs_field,
        cert.signature(),
        cert.signature_algorithm(),
        cert.tbs_certificate().subject_public_key_info(),
    )
}

fn application_hash(
    _pe: &PkiEnvironment,
    algorithm: &AlgorithmIdentifierOwned,
    message: &[u8],
) -> certval::Result<Vec<u8>> {
    if algorithm.oid != PKIXALG_SHA256 {
        return Err(Error::Unrecognized);
    }
    Ok(Sha256::digest(message).to_vec())
}

#[test]
fn population_leaves_crypto_to_the_application() {
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    let sha256 = AlgorithmIdentifierOwned {
        oid: PKIXALG_SHA256,
        parameters: None,
    };

    assert_eq!(verify_fixture(&pe), Err(Error::Unrecognized));
    assert_eq!(
        pe.calculate_hash(&pe, &sha256, b"abc"),
        Err(Error::Unrecognized)
    );

    pe.add_calculate_hash_callback(application_hash);
    assert_eq!(
        pe.calculate_hash(&pe, &sha256, b"abc").unwrap(),
        hex_literal::hex!("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD")
    );
    // Installing a hasher must not silently add a signature verifier.
    assert_eq!(verify_fixture(&pe), Err(Error::Unrecognized));
}

struct RejectingVerifier(Arc<AtomicUsize>);

impl VerifySignatureMessage for RejectingVerifier {
    fn verify_signature_message(
        &self,
        _pe: &PkiEnvironment,
        _message: &[u8],
        _signature: &BitString,
        _algorithm: &AlgorithmIdentifierOwned,
        _key: &SubjectPublicKeyInfoOwned,
    ) -> certval::Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(Error::PathValidation(
            PathValidationStatus::SignatureVerificationFailure,
        ))
    }
}

#[test]
fn an_application_verifiers_rejection_is_authoritative() {
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    let calls = Arc::new(AtomicUsize::new(0));
    pe.add_verify_signature_message_callback(RejectingVerifier(calls.clone()));
    let later_calls = Arc::new(AtomicUsize::new(0));
    pe.add_verify_signature_message_callback(RejectingVerifier(later_calls.clone()));

    assert_eq!(
        verify_fixture(&pe),
        Err(Error::PathValidation(
            PathValidationStatus::SignatureVerificationFailure
        ))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(later_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn path_validation_keeps_rsa_key_size_policy_without_software_rsa() {
    let ta = PDVTrustAnchorChoice::try_from(
        include_bytes!("examples/TrustAnchorRootCertificate.crt").as_slice(),
    )
    .unwrap();
    let mut ca =
        PDVCertificate::try_from(include_bytes!("examples/GoodCACert.crt").as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut target = PDVCertificate::try_from(
        include_bytes!("examples/ValidCertificatePathTest1EE.crt").as_slice(),
    )
    .unwrap();
    target.parse_extensions(EXTS_OF_INTEREST);
    let path = CertificationPath::new(ta, vec![ca], target);
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    let mut settings = CertificationPathSettings::default();
    settings.set_require_ta_store(false);
    settings.set_time_of_interest(TimeOfInterest::disabled());
    settings.set_min_rsa_modulus_bits(3072);
    let mut results = CertificationPathResults::default();

    assert_eq!(
        pe.validate_path(&pe, &settings, &path, &mut results),
        Err(Error::PathValidation(
            PathValidationStatus::InsufficientKeySize
        ))
    );
    assert_eq!(results.get_failure_index(), Some(0));

    // Passing the key-size policy still requires a provider for the signatures.
    settings.set_min_rsa_modulus_bits(2048);
    assert_eq!(
        pe.validate_path(&pe, &settings, &path, &mut results),
        Err(Error::PathValidation(
            PathValidationStatus::SignatureVerificationFailure
        ))
    );
}
