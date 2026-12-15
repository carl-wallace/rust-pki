//! The path validator remains usable when crypto callbacks come from the application.

#![cfg(not(feature = "rustcrypto"))]

use certval::*;
use der::{asn1::BitString, referenced::OwnedToRef, Decode};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use x509_cert::Certificate;

const P256_ROOT: &[u8] =
    include_bytes!("examples/PKITS_data_p256/certs/TrustAnchorRootCertificate.crt");
const P256_CA: &[u8] = include_bytes!("examples/PKITS_data_p256/certs/GoodCACert.crt");
const P256_TARGET: &[u8] =
    include_bytes!("examples/PKITS_data_p256/certs/ValidCertificatePathTest1EE.crt");

fn verify_fixture(pe: &PkiEnvironment) -> certval::Result<()> {
    let bytes = P256_ROOT;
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

/// A real verifier registered by the application, using only a dev-dependency.
/// The file's feature gate ensures certval's bundled callbacks are unavailable.
struct ApplicationP256Verifier(Arc<AtomicUsize>);

impl VerifySignatureMessage for ApplicationP256Verifier {
    fn verify_signature_message(
        &self,
        _pe: &PkiEnvironment,
        message: &[u8],
        signature: &BitString,
        algorithm: &AlgorithmIdentifierOwned,
        key: &SubjectPublicKeyInfoOwned,
    ) -> certval::Result<()> {
        if algorithm.oid != PKIXALG_ECDSA_WITH_SHA256 {
            return Err(Error::Unrecognized);
        }
        self.0.fetch_add(1, Ordering::SeqCst);
        if algorithm.parameters.is_some() {
            return Err(Error::PathValidation(PathValidationStatus::EncodingError));
        }
        // SPKI decoding also checks the EC algorithm and P-256 named curve.
        let key = VerifyingKey::try_from(key.owned_to_ref())
            .map_err(|_| Error::PathValidation(PathValidationStatus::EncodingError))?;
        let signature = Signature::from_der(
            signature
                .as_bytes()
                .ok_or(Error::PathValidation(PathValidationStatus::EncodingError))?,
        )
        .map_err(|_| Error::PathValidation(PathValidationStatus::SignatureVerificationFailure))?;
        key.verify(message, &signature)
            .map_err(|_| Error::PathValidation(PathValidationStatus::SignatureVerificationFailure))
    }
}

#[test]
fn application_verifier_checks_a_real_signature() {
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    assert_eq!(verify_fixture(&pe), Err(Error::Unrecognized));

    let calls = Arc::new(AtomicUsize::new(0));
    pe.add_verify_signature_message_callback(ApplicationP256Verifier(calls.clone()));
    assert_eq!(verify_fixture(&pe), Ok(()));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let certificate = Certificate::from_der(P256_ROOT).unwrap();
    let signed = DeferDecodeSigned::from_der(P256_ROOT).unwrap();
    let mut changed = certificate.signature().as_bytes().unwrap().to_vec();
    *changed.last_mut().unwrap() ^= 1;
    let changed = BitString::from_bytes(&changed).unwrap();
    assert_eq!(
        pe.verify_signature_message(
            &pe,
            &signed.tbs_field,
            &changed,
            certificate.signature_algorithm(),
            certificate.tbs_certificate().subject_public_key_info(),
        ),
        Err(Error::PathValidation(
            PathValidationStatus::SignatureVerificationFailure
        ))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn application_verifier_validates_a_signed_certificate_path() {
    let mut anchor = PDVTrustAnchorChoice::try_from(P256_ROOT).unwrap();
    anchor.parse_extensions(EXTS_OF_INTEREST);
    let mut ca = PDVCertificate::try_from(P256_CA).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut target = PDVCertificate::try_from(P256_TARGET).unwrap();
    target.parse_extensions(EXTS_OF_INTEREST);
    let path = CertificationPath::new(anchor, vec![ca], target);

    let mut anchors = TaSource::new();
    anchors.push(CertFile {
        filename: "TrustAnchorRootCertificate.crt".to_string(),
        bytes: P256_ROOT.to_vec(),
    });
    anchors.initialize().unwrap();

    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(anchors));
    let calls = Arc::new(AtomicUsize::new(0));
    pe.add_verify_signature_message_callback(ApplicationP256Verifier(calls.clone()));
    pe.add_calculate_hash_callback(application_hash);

    let mut settings = CertificationPathSettings::default();
    settings.set_require_ta_store(true);
    // The unmodified public PKITS P-256 chain is valid from 2010 through 2030.
    // Fix validation at 2025-01-01 so both std and no_std exercise time checks.
    settings.set_time_of_interest(TimeOfInterest::from_unix_secs(1_735_689_600).unwrap());
    let mut results = CertificationPathResults::default();
    assert_eq!(
        pe.validate_path(&pe, &settings, &path, &mut results),
        Ok(())
    );
    assert_eq!(
        results.get_validation_status(),
        Some(PathValidationStatus::Valid)
    );
    // Both the intermediate and target must have reached the real verifier.
    assert_eq!(calls.load(Ordering::SeqCst), 2);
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
