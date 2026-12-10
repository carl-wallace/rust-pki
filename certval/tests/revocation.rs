#![cfg(feature = "revocation")]

#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[tokio::test]
async fn stapled_crl_async() {
    use certval::environment::pki_environment::PkiEnvironment;
    use certval::path_settings::*;
    use certval::validator::path_validator::*;
    use certval::*;

    // Target expires UTCTime 02/08/2022 23:59:59 GMT
    // CA expires UTCTime 31/12/2030 23:59:59 GMT

    let der_encoded_ta = include_bytes!("examples/harvard.edu/0-ta.der");
    let der_encoded_ca = include_bytes!("examples/harvard.edu/1.der");
    let der_encoded_ca_crl = include_bytes!("examples/harvard.edu/1-crl.crl");
    let der_encoded_ee = include_bytes!("examples/harvard.edu/2-target.der");
    let der_encoded_ee_crl = include_bytes!("examples/harvard.edu/2-crl.crl");

    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();
    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();

    let chain = vec![ca];

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    let mut pe2 = PkiEnvironment::new();
    pe2.add_validate_path_callback(validate_path_rfc5280);

    ee.parse_extensions(EXTS_OF_INTEREST);

    let mut cert_path = CertificationPath::new(ta, chain, ee);

    cert_path.crls[0] = Some(der_encoded_ca_crl.to_vec());
    cert_path.crls[1] = Some(der_encoded_ee_crl.to_vec());

    let mut cps = CertificationPathSettings::new();
    cps.set_check_ocsp_from_aia(false);
    cps.set_require_ta_store(false);
    let mut cpr = CertificationPathResults::new();

    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1646567209).unwrap());
        let mut r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
        if r.is_err() {
            panic!("Failed to successfully check revocation using stapled OCSP responses");
        }
    }
    #[cfg(feature = "remote")]
    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1646567209).unwrap());
        let mut r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
        if r.is_err() {
            panic!("Failed to successfully check revocation after failing over from stapled OCSP responses to dynamic");
        }
    }
    #[cfg(not(feature = "remote"))]
    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1649245609).unwrap());
        let r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        #[cfg(feature = "revocation")]
        {
            let r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
            if r.is_ok() {
                panic!("Failed to reject stale stapled CRLs");
            }
        }
    }
}

#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[tokio::test]
async fn stapled_mix_async() {
    use certval::environment::pki_environment::PkiEnvironment;
    use certval::path_settings::*;
    use certval::validator::path_validator::*;
    use certval::*;

    // Target expires UTCTime 02/08/2022 23:59:59 GMT
    // CA expires UTCTime 31/12/2030 23:59:59 GMT

    let der_encoded_ta = include_bytes!("examples/harvard.edu/0-ta.der");
    let der_encoded_ca = include_bytes!("examples/harvard.edu/1.der");
    let der_encoded_ca_ocsp = include_bytes!("examples/harvard.edu/1-ocsp.ocspResp");
    let der_encoded_ee = include_bytes!("examples/harvard.edu/2-target.der");
    let der_encoded_ee_crl = include_bytes!("examples/harvard.edu/2-crl.crl");

    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();

    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();

    let chain = vec![ca];

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    let mut pe2 = PkiEnvironment::new();
    pe2.add_validate_path_callback(validate_path_rfc5280);

    ee.parse_extensions(EXTS_OF_INTEREST);

    let mut cert_path = CertificationPath::new(ta, chain, ee);

    cert_path.ocsp_responses[0] = Some(der_encoded_ca_ocsp.to_vec());
    cert_path.crls[1] = Some(der_encoded_ee_crl.to_vec());

    let mut cps = CertificationPathSettings::new();
    cps.set_require_ta_store(false);

    cps.set_check_ocsp_from_aia(false);
    cps.set_check_crldp_http(false);
    let mut cpr = CertificationPathResults::new();

    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1646567209).unwrap());
        let mut r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
        if r.is_err() {
            panic!("Failed to successfully check revocation using stapled OCSP responses");
        }
    }
    #[cfg(feature = "remote")]
    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1646567209).unwrap());
        let mut r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
        if r.is_err() {
            panic!("Failed to successfully check revocation after failing over from stapled OCSP responses to dynamic");
        }
    }
    #[cfg(not(feature = "remote"))]
    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1649245609).unwrap());
        let r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        #[cfg(feature = "revocation")]
        {
            let r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
            if r.is_ok() {
                panic!("Failed to reject stale stapled CRLs");
            }
        }
    }
}

#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[tokio::test]
async fn cached_crl_async() {
    use certval::environment::pki_environment::PkiEnvironment;
    use certval::path_settings::*;
    use certval::validator::path_validator::*;
    use certval::CrlSourceFolders;
    use certval::*;
    use std::path::PathBuf;

    // Target expires UTCTime 02/08/2022 23:59:59 GMT
    // CA expires UTCTime 31/12/2030 23:59:59 GMT

    let der_encoded_ta = include_bytes!("examples/makaan.com/0-ta.der");
    let der_encoded_ca = include_bytes!("examples/makaan.com/1.der");
    let der_encoded_ee = include_bytes!("examples/makaan.com/2-target.der");

    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();

    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();

    let chain = vec![ca];

    let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    d.push("tests/examples/makaan.com/crls");
    let crl_source = CrlSourceFolders::new(d.as_path().to_str().unwrap());
    if crl_source
        .index_crls(TimeOfInterest::from_unix_secs(1647011592).unwrap())
        .is_err()
    {
        panic!("Failed to index CRLs")
    }

    let v = crl_source.get_crls(&ee).unwrap();
    assert_eq!(1, v.len());

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_crl_source(Box::new(crl_source));
    pe.add_revocation_cache(Box::new(RevocationCache::new()));

    ee.parse_extensions(EXTS_OF_INTEREST);

    let cert_path = CertificationPath::new(ta, chain, ee);

    let mut cps = CertificationPathSettings::new();
    cps.set_require_ta_store(false);
    cps.set_check_ocsp_from_aia(false);
    cps.set_check_crldp_http(false);
    let mut cpr = CertificationPathResults::new();

    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1647011592).unwrap());
        let mut r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
        if r.is_err() {
            panic!("Failed to successfully check revocation using cached CRLs");
        }
    }

    pe.clear_crl_sources();

    let mut cpr = CertificationPathResults::new();

    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1647011592).unwrap());
        let mut r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
        if r.is_err() {
            panic!("Failed to successfully check revocation using cached CRLs");
        }
    }
}

// keep_entries_in_memory: a CRL verified once (as process_crl would, via keep_verified_crl) is
// retained in memory so get_status answers subsequent certificates straight from the sorted
// serials, sustaining the RevocationStatusCache without a per-certificate memo entry. The memo
// (cache_map) is never populated here, so a Valid result can only come from the kept serials.
// Kept entries are bound to the SPKI that verified the CRL: a lookup on behalf of an issuer with
// a different key (e.g. a same-name CA across a key rollover) must miss and abstain.
#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[test]
fn keep_entries_in_memory_sustains_revocation_cache() {
    use certval::*;
    use der::Decode;
    use std::path::PathBuf;
    use x509_cert::{certificate::Raw, crl::CertificateList};

    let der_encoded_ee = include_bytes!("examples/makaan.com/2-target.der");
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);

    // The CA that issued the EE and signed the CRLs: the issuer process_crl would have verified
    // the CRL against before offering it for retention.
    let der_encoded_ca = include_bytes!("examples/makaan.com/1.der");
    let ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    let issuer: &dyn SubjectNameAndKey = ca.decoded();

    // A different subject with a different key, standing in for a wrong-key issuer.
    let der_encoded_ta = include_bytes!("examples/makaan.com/0-ta.der");
    let ta = PDVCertificate::try_from(der_encoded_ta.as_slice()).unwrap();
    let wrong_issuer: &dyn SubjectNameAndKey = ta.decoded();

    let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    d.push("tests/examples/makaan.com/crls");
    let folder = d.as_path().to_str().unwrap();
    let toi = TimeOfInterest::from_unix_secs(1647011592).unwrap();

    // Flag off: the store abstains as a RevocationStatusCache (original behavior preserved).
    let plain = CrlSourceFolders::with_options(folder, false);
    plain.index_crls(toi).unwrap();
    assert_eq!(
        plain.get_status(&ee, issuer, toi),
        PathValidationStatus::RevocationStatusNotDetermined
    );

    // Flag on: no answer until a CRL has been verified and kept, then Valid straight from memory.
    let store = CrlSourceFolders::with_options(folder, true);
    store.index_crls(toi).unwrap();
    assert_eq!(
        store.get_status(&ee, issuer, toi),
        PathValidationStatus::RevocationStatusNotDetermined,
        "must not answer before a CRL is verified and kept"
    );

    let crls = store.get_crls(&ee).unwrap();
    assert_eq!(1, crls.len());
    let crl = CertificateList::<Raw>::from_der(&crls[0]).unwrap();
    // Stand in for the post-verify call process_crl makes.
    store
        .keep_verified_crl(&crls[0], &crl, issuer, toi, false)
        .unwrap();

    assert_eq!(
        store.get_status(&ee, issuer, toi),
        PathValidationStatus::Valid,
        "EE (not revoked) must be answered from the kept serials"
    );

    // Same certificate, same kept CRL, but on behalf of an issuer with a different key: the kept
    // entries must not answer (name-only matching would wrongly return Valid here).
    assert_eq!(
        store.get_status(&ee, wrong_issuer, toi),
        PathValidationStatus::RevocationStatusNotDetermined,
        "kept serials must be bound to the key that verified the CRL"
    );
}

// preload_crls: the CRLs of every registered issuer (here the Amazon root as trust anchor and
// Server CA 1B as CA certificate) are verified and kept before any certificate needs them, so the
// target is answered from the kept serials without process_crl having run. At a later time of
// interest, when both CRLs have gone stale since the folder was indexed, the same checks first use
// applies refuse them and nothing is kept. The CA certificate is found whether its source was set
// with set_certificate_source or added with add_certificate_source.
#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[test]
fn preload_crls_keeps_the_registered_issuers_crls() {
    use certval::*;
    use std::path::PathBuf;
    use std::sync::Arc;

    let der_encoded_ee = include_bytes!("examples/makaan.com/2-target.der");
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);
    let der_encoded_ca = include_bytes!("examples/makaan.com/1.der");
    let ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();

    let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    d.push("tests/examples/makaan.com/crls");
    let folder = d.as_path().to_str().unwrap().to_string();

    let preload_at = |toi: TimeOfInterest, added: bool| {
        let mut cps = CertificationPathSettings::new();
        cps.set_time_of_interest(toi);

        let mut ta_source = TaSource::new();
        ta_source.push(CertFile {
            filename: "0-ta.der".to_string(),
            bytes: include_bytes!("examples/makaan.com/0-ta.der").to_vec(),
        });
        ta_source.initialize().unwrap();
        let mut cert_source = CertSource::new();
        cert_source.push(CertFile {
            filename: "1.der".to_string(),
            bytes: der_encoded_ca.to_vec(),
        });
        cert_source.initialize(&cps).unwrap();

        let store = Arc::new(CrlSourceFolders::with_options(&folder, true));
        // Indexed as of when both CRLs were current, as a folder is when it is filled; the
        // preload then applies its own checks as of `toi`.
        store
            .index_crls(TimeOfInterest::from_unix_secs(1647011592).unwrap())
            .unwrap();

        let mut pe = PkiEnvironment::new();
        pe.populate_5280_pki_environment();
        pe.add_trust_anchor_source(Box::new(ta_source));
        if added {
            pe.add_certificate_source(Box::new(cert_source));
        } else {
            pe.set_certificate_source(cert_source);
        }
        pe.add_crl_source(Box::new(Arc::clone(&store)));
        assert_eq!(
            store.get_status(&ee, ca.decoded(), toi),
            PathValidationStatus::RevocationStatusNotDetermined,
            "nothing is kept before the preload"
        );
        let report = pe.preload_crls(&cps);
        (report, store)
    };

    let toi = TimeOfInterest::from_unix_secs(1647011592).unwrap();
    for added in [false, true] {
        let (report, store) = preload_at(toi, added);
        assert_eq!(report.issuers, 2, "added: {added}");
        assert_eq!(
            report.loaded, 2,
            "the root's CRL and Server CA 1B's (added: {added}): {report:?}"
        );
        assert!(report.failed.is_empty(), "{report:?}");
        assert!(report.without_crl.is_empty(), "{report:?}");
        assert_eq!(
            store.get_status(&ee, ca.decoded(), toi),
            PathValidationStatus::Valid,
            "answered from the preloaded CRL (added: {added})"
        );
    }

    // A year on, both CRLs are past nextUpdate: refused, reported, and nothing kept.
    let later = TimeOfInterest::from_unix_secs(1647011592 + 365 * 24 * 3600).unwrap();
    let (report, store) = preload_at(later, false);
    assert_eq!(report.loaded, 0, "{report:?}");
    assert_eq!(report.failed.len(), 2, "{report:?}");
    assert_eq!(
        store.get_status(&ee, ca.decoded(), later),
        PathValidationStatus::RevocationStatusNotDetermined
    );
}

// An expired kept CRL is evicted on the next insert (bounding memory) unless retention is requested.
// The eviction reference is the inserting operation's time of interest; a later insert at a time past
// the kept CRL's nextUpdate drops it -- unless retain_expired is set, so retroactive / past-time-of-
// interest checks (long-term validation) can still be answered from it.
#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[test]
fn keep_entries_expired_eviction_and_retain() {
    use certval::*;
    use der::Decode;
    use std::path::PathBuf;
    use x509_cert::{certificate::Raw, crl::CertificateList};

    let der_encoded_ee = include_bytes!("examples/makaan.com/2-target.der");
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);
    let der_encoded_ca = include_bytes!("examples/makaan.com/1.der");
    let ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    let issuer: &dyn SubjectNameAndKey = ca.decoded();
    // A distinct verifier key, used only to drive a second, different-scope insert (so the evicted
    // slot is not re-created by the insert that triggered the eviction).
    let der_encoded_ta = include_bytes!("examples/makaan.com/0-ta.der");
    let ta = PDVCertificate::try_from(der_encoded_ta.as_slice()).unwrap();
    let other_key: &dyn SubjectNameAndKey = ta.decoded();

    let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    d.push("tests/examples/makaan.com/crls");
    let folder = d.as_path().to_str().unwrap();
    let toi = TimeOfInterest::from_unix_secs(1647011592).unwrap(); // within the CRL's window
    let future = TimeOfInterest::from_unix_secs(4102444800).unwrap(); // year 2100, past nextUpdate

    // Keep the CRL under `issuer` at a time in its window (EE answered from memory), then do a second
    // insert (different scope) at `future`; return whether the original entry still answers at `toi`.
    let run = |retain_expired: bool| -> PathValidationStatus {
        let store = CrlSourceFolders::with_options(folder, true);
        store.index_crls(toi).unwrap();
        let crls = store.get_crls(&ee).unwrap();
        let crl = CertificateList::<Raw>::from_der(&crls[0]).unwrap();
        store
            .keep_verified_crl(&crls[0], &crl, issuer, toi, false)
            .unwrap();
        assert_eq!(
            store.get_status(&ee, issuer, toi),
            PathValidationStatus::Valid
        );
        store
            .keep_verified_crl(&crls[0], &crl, other_key, future, retain_expired)
            .unwrap();
        store.get_status(&ee, issuer, toi)
    };

    assert_eq!(
        run(false),
        PathValidationStatus::RevocationStatusNotDetermined,
        "expired kept CRL must be evicted on the next insert when retain is off"
    );
    assert_eq!(
        run(true),
        PathValidationStatus::Valid,
        "expired kept CRL must be retained when retain is on"
    );
}

#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[tokio::test]
async fn cached_crl_revoked_async() {
    use certval::environment::pki_environment::PkiEnvironment;
    use certval::path_settings::*;
    use certval::validator::path_validator::*;
    use certval::CrlSourceFolders;
    use certval::*;
    use std::path::PathBuf;

    // Target expires UTCTime 02/08/2022 23:59:59 GMT
    // CA expires UTCTime 31/12/2030 23:59:59 GMT

    let der_encoded_ta = include_bytes!("examples/intel.com/0-ta.der");
    let der_encoded_ca = include_bytes!("examples/intel.com/1.der");
    let der_encoded_ee = include_bytes!("examples/intel.com/2-target.der");

    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();

    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();

    let chain = vec![ca];

    let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    d.push("tests/examples/intel.com/crls");
    let crl_source = CrlSourceFolders::new(d.as_path().to_str().unwrap());
    if crl_source
        .index_crls(TimeOfInterest::from_unix_secs(1647011592).unwrap())
        .is_err()
    {
        panic!("Failed to index CRLs")
    }

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_crl_source(Box::new(crl_source));
    pe.add_revocation_cache(Box::new(RevocationCache::new()));

    ee.parse_extensions(EXTS_OF_INTEREST);

    let cert_path = CertificationPath::new(ta, chain, ee);

    let mut cps = CertificationPathSettings::new();
    cps.set_require_ta_store(false);
    cps.set_check_ocsp_from_aia(false);
    cps.set_check_crldp_http(false);
    let mut cpr = CertificationPathResults::new();

    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1647011592).unwrap());
        let r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        if let Err(e) = check_revocation(&pe, &cps, &cert_path, &mut cpr).await {
            if Error::PathValidation(PathValidationStatus::CertificateRevokedEndEntity) != e {
                panic!("Failed to yield revoked end entity result (failed with other error)");
            }
        } else {
            panic!("Failed to yield revoked end entity result");
        }
    }

    pe.clear_crl_sources();

    let mut cpr = CertificationPathResults::new();

    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1647011592).unwrap());
        let r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        if let Err(e) = check_revocation(&pe, &cps, &cert_path, &mut cpr).await {
            if Error::PathValidation(PathValidationStatus::CertificateRevokedEndEntity) != e {
                panic!("Failed to yield revoked end entity result (failed with other error)");
            }
        } else {
            panic!("Failed to yield revoked end entity result");
        }
    }
}

#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[tokio::test]
async fn cached_crl_revoked_remote_async() {
    use certval::environment::pki_environment::PkiEnvironment;
    use certval::path_settings::*;
    use certval::validator::path_validator::*;
    use certval::CrlSourceFolders;
    use certval::*;
    use std::path::PathBuf;

    // Target expires UTCTime 02/08/2022 23:59:59 GMT
    // CA expires UTCTime 31/12/2030 23:59:59 GMT

    let der_encoded_ta = include_bytes!("examples/intel.com/0-ta.der");
    let der_encoded_ca = include_bytes!("examples/intel.com/1.der");
    let der_encoded_ee = include_bytes!("examples/intel.com/2-target.der");

    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();

    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();

    let chain = vec![ca];

    let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    d.push("tests/examples/intel.com/crls2");
    let crl_source = CrlSourceFolders::new(d.as_path().to_str().unwrap());
    if crl_source
        .index_crls(TimeOfInterest::from_unix_secs(1647011592).unwrap())
        .is_err()
    {
        panic!("Failed to index CRLs")
    }

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_crl_source(Box::new(crl_source));
    pe.add_revocation_cache(Box::new(RevocationCache::new()));

    ee.parse_extensions(EXTS_OF_INTEREST);

    let cert_path = CertificationPath::new(ta, chain, ee);

    let mut cps = CertificationPathSettings::new();
    cps.set_require_ta_store(false);
    cps.set_check_ocsp_from_aia(false);
    let mut cpr = CertificationPathResults::new();

    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1647011592).unwrap());
        let r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }

        if let Err(e) = check_revocation(&pe, &cps, &cert_path, &mut cpr).await {
            if Error::PathValidation(PathValidationStatus::CertificateRevokedEndEntity) != e {
                panic!("Failed to yield revoked end entity result (failed with other error)");
            }
        } else {
            panic!("Failed to yield revoked end entity result");
        }
    }

    pe.clear_crl_sources();

    let mut cpr = CertificationPathResults::new();

    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1647011592).unwrap());
        let r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        if let Err(e) = check_revocation(&pe, &cps, &cert_path, &mut cpr).await {
            if Error::PathValidation(PathValidationStatus::CertificateRevokedEndEntity) != e {
                panic!("Failed to yield revoked end entity result (failed with other error)");
            }
        } else {
            panic!("Failed to yield revoked end entity result");
        }
    }
}

#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[tokio::test]
async fn cached_crl_remote_async() {
    use certval::environment::pki_environment::PkiEnvironment;
    use certval::path_settings::*;
    use certval::validator::path_validator::*;
    use certval::CrlSourceFolders;
    use certval::*;
    use std::path::PathBuf;

    // Target expires UTCTime 02/08/2022 23:59:59 GMT
    // CA expires UTCTime 31/12/2030 23:59:59 GMT

    let der_encoded_ta = include_bytes!("examples/makaan.com/0-ta.der");
    let der_encoded_ca = include_bytes!("examples/makaan.com/1.der");
    let der_encoded_ee = include_bytes!("examples/makaan.com/2-target.der");

    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();

    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();

    let chain = vec![ca];

    let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    d.push("tests/examples/makaan.com/crls2");
    let crl_source = CrlSourceFolders::new(d.as_path().to_str().unwrap());
    if crl_source
        .index_crls(TimeOfInterest::from_unix_secs(1647011592).unwrap())
        .is_err()
    {
        panic!("Failed to index CRLs")
    }

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_crl_source(Box::new(crl_source));
    pe.add_revocation_cache(Box::new(RevocationCache::new()));

    ee.parse_extensions(EXTS_OF_INTEREST);

    let cert_path = CertificationPath::new(ta, chain, ee);

    let mut cps = CertificationPathSettings::new();
    cps.set_require_ta_store(false);
    cps.set_check_ocsp_from_aia(false);
    let mut cpr = CertificationPathResults::new();

    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1647011592).unwrap());
        let mut r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
        if r.is_err() {
            panic!("Failed to successfully check revocation using cached CRLs");
        }
    }

    pe.clear_crl_sources();

    let mut cpr = CertificationPathResults::new();

    {
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1647011592).unwrap());
        let mut r = pe.validate_path(&pe, &cps, &cert_path, &mut cpr);
        if r.is_err() {
            panic!("Failed to successfully validate path");
        }
        r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
        if r.is_err() {
            panic!("Failed to successfully check revocation using cached CRLs");
        }
    }
}

// Live end-to-end OCSP nonce round-trip against the DoD responder (ocsp.disa.mil), which honors
// nonces. Ignored by default: it needs live network access and an unexpired DoD leaf. The offline
// counterpart (deterministic, always run) is `ocsp_offline_replay_delegated_responder_with_nonce`
// in src/revocation/ocsp_client.rs, which replays a response harvested from this same responder.
// When cert 47 (exp 2026-11-21) or the responder cert rotates, re-harvest examples/ocsp_dod/.
// Run with: cargo test -p certval --features rsa -- --ignored live_ocsp_nonce_disa
#[cfg(all(feature = "remote", feature = "rsa"))]
#[ignore = "requires live network to ocsp.disa.mil and an unexpired DoD leaf (cert 47)"]
#[tokio::test]
async fn live_ocsp_nonce_disa() {
    use certval::*;
    use der::Decode;
    use x509_cert::certificate::{CertificateInner, Raw};

    let _ = pretty_env_logger::try_init();

    let issuer =
        CertificateInner::<Raw>::from_der(include_bytes!("examples/ocsp_dod/ca63.der")).unwrap();
    let mut target =
        PDVCertificate::try_from(include_bytes!("examples/ocsp_dod/47.der").as_slice()).unwrap();
    target.parse_extensions(EXTS_OF_INTEREST);

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();

    let mut cps = CertificationPathSettings::new();
    // Require the responder to echo the nonce we send; DoD's responder honors nonces.
    cps.set_ocsp_aia_nonce_setting(OcspNonceSetting::SendNonceRequireMatch);

    let mut cpr = CertificationPathResults::new();
    cpr.prepare_revocation_results(1).unwrap();

    let r = send_ocsp_request(
        &pe,
        &cps,
        "http://ocsp.disa.mil",
        &target,
        &issuer,
        &mut cpr,
        0,
    )
    .await;
    assert!(
        r.is_ok(),
        "live DoD OCSP with SendNonceRequireMatch should succeed (nonce echoed), got {r:?}"
    );
}

// A trust anchor expressed as a name plus public key with no wrapped certificate (as webpki roots
// are) can serve as the CRL issuer during revocation checking. Before the SubjectNameAndKey trait,
// revocation hard-failed on such an anchor: get_certificate_from_trust_anchor returned None, so
// check_revocation returned Error::Unrecognized before checking anything. This mirrors
// stapled_crl_async but strips the trust anchor to name+SPKI form (same name and key).
#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[tokio::test]
async fn stapled_crl_name_and_spki_trust_anchor() {
    use certval::environment::pki_environment::PkiEnvironment;
    use certval::path_settings::*;
    use certval::*;
    use der::asn1::OctetString;
    use der::Decode;
    use x509_cert::anchor::{CertPathControls, TrustAnchorChoice, TrustAnchorInfo};
    use x509_cert::certificate::{Certificate, Raw};

    let der_encoded_ta = include_bytes!("examples/harvard.edu/0-ta.der");
    let der_encoded_ca = include_bytes!("examples/harvard.edu/1.der");
    let der_encoded_ca_crl = include_bytes!("examples/harvard.edu/1-crl.crl");
    let der_encoded_ee = include_bytes!("examples/harvard.edu/2-target.der");
    let der_encoded_ee_crl = include_bytes!("examples/harvard.edu/2-crl.crl");

    // Build a name+SPKI trust anchor from the real root: same name and public key, but no wrapped
    // certificate (cert_path.certificate = None), i.e. the shape a webpki root has.
    let root = Certificate::from_der(der_encoded_ta.as_slice()).unwrap();
    let cp: CertPathControls<Raw> = CertPathControls {
        ta_name: root.tbs_certificate().subject().clone(),
        certificate: None,
        policy_set: None,
        policy_flags: None,
        name_constr: None,
        path_len_constraint: None,
    };
    let tai: TrustAnchorInfo<Raw> = TrustAnchorInfo {
        version: Default::default(),
        pub_key: root.tbs_certificate().subject_public_key_info().clone(),
        key_id: OctetString::new(vec![0u8; 20]).unwrap(),
        ta_title: None,
        cert_path: Some(cp),
        extensions: None,
        ta_title_lang_tag: None,
    };
    let ta = PDVTrustAnchorChoice::try_from(TrustAnchorChoice::TaInfo(tai)).unwrap();
    // The condition that used to break revocation: this anchor has no embedded certificate.
    assert!(get_certificate_from_trust_anchor(ta.decoded()).is_none());

    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();

    let mut cert_path = CertificationPath::new(ta, vec![ca], ee);
    // crls[0] (CA's CRL) is signed by the root -> verified using the name+SPKI trust anchor's key.
    cert_path.crls[0] = Some(der_encoded_ca_crl.to_vec());
    cert_path.crls[1] = Some(der_encoded_ee_crl.to_vec());

    let mut cps = CertificationPathSettings::new();
    cps.set_check_revocation_status(true);
    cps.set_check_ocsp_from_aia(false);
    cps.set_require_ta_store(false);
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1646567209).unwrap());

    let mut cpr = CertificationPathResults::new();
    let r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
    assert!(
        r.is_ok(),
        "revocation should succeed using stapled CRLs with a name+SPKI trust anchor as CRL issuer, got {r:?}"
    );
}

// Affirm that revocation checking honors the configuration knobs that limit it, and — crucially —
// fails closed (RevocationStatusNotDetermined) whenever a required status cannot be determined. All
// cases are deterministic: OCSP-from-AIA and CRL-DP HTTP fetching are pinned off, so no network is
// used and revocation status comes only from stapled CRLs (or nothing).
#[cfg(all(feature = "std", feature = "rsa"))]
mod revocation_config {
    use certval::*;

    const TA: &[u8] = include_bytes!("examples/harvard.edu/0-ta.der");
    const CA: &[u8] = include_bytes!("examples/harvard.edu/1.der");
    const CA_CRL: &[u8] = include_bytes!("examples/harvard.edu/1-crl.crl");
    const EE: &[u8] = include_bytes!("examples/harvard.edu/2-target.der");
    const EE_CRL: &[u8] = include_bytes!("examples/harvard.edu/2-crl.crl");
    // A time within the harvard.edu chain's validity window (the target expires Feb 2022).
    const TOI: u64 = 1646567209;

    fn make_pe() -> PkiEnvironment {
        let mut pe = PkiEnvironment::new();
        pe.populate_5280_pki_environment();
        pe
    }

    fn make_path() -> CertificationPath {
        let ta = PDVTrustAnchorChoice::try_from(TA).unwrap();
        let mut ca = PDVCertificate::try_from(CA).unwrap();
        ca.parse_extensions(EXTS_OF_INTEREST);
        let mut ee = PDVCertificate::try_from(EE).unwrap();
        ee.parse_extensions(EXTS_OF_INTEREST);
        CertificationPath::new(ta, vec![ca], ee)
    }

    fn base_cps() -> CertificationPathSettings {
        let mut cps = CertificationPathSettings::new();
        cps.set_require_ta_store(false);
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(TOI).unwrap());
        // Deterministic: no network-driven revocation sources.
        cps.set_check_ocsp_from_aia(false);
        cps.set_check_crldp_http(false);
        cps
    }

    async fn run(
        cps: &CertificationPathSettings,
        staple: impl Fn(&mut CertificationPath),
    ) -> Result<()> {
        let pe = make_pe();
        let mut path = make_path();
        staple(&mut path);
        let mut cpr = CertificationPathResults::new();
        check_revocation(&pe, cps, &path, &mut cpr).await
    }

    fn staple_both(p: &mut CertificationPath) {
        p.crls[0] = Some(CA_CRL.to_vec());
        p.crls[1] = Some(EE_CRL.to_vec());
    }
    fn staple_ca_only(p: &mut CertificationPath) {
        p.crls[0] = Some(CA_CRL.to_vec());
    }
    fn staple_none(_p: &mut CertificationPath) {}

    fn is_not_determined(r: &Result<()>) -> bool {
        matches!(
            r,
            Err(Error::PathValidation(
                PathValidationStatus::RevocationStatusNotDetermined
            ))
        )
    }

    // Stapled CRLs cover every certificate -> status is determined -> Ok.
    #[tokio::test]
    async fn stapled_crls_determine_status() {
        let r = run(&base_cps(), staple_both).await;
        assert!(r.is_ok(), "stapled CRLs should determine status, got {r:?}");
    }

    // Revocation enabled with no source of any kind must fail closed.
    #[tokio::test]
    async fn no_revocation_info_fails_closed() {
        let r = run(&base_cps(), staple_none).await;
        assert!(is_not_determined(&r), "expected fail-closed, got {r:?}");
    }

    // The single top-level opt-out returns Ok without determining status.
    #[tokio::test]
    async fn revocation_disabled_returns_ok() {
        let mut cps = base_cps();
        cps.set_check_revocation_status(false);
        assert!(run(&cps, staple_none).await.is_ok());
    }

    // Disabling the CRL source type must NOT open the gate: with no other source, still fail closed.
    #[tokio::test]
    async fn check_crls_off_without_source_fails_closed() {
        let mut cps = base_cps();
        cps.set_check_crls(false);
        let r = run(&cps, staple_none).await;
        assert!(is_not_determined(&r), "expected fail-closed, got {r:?}");
    }

    // Stapled rev info is consumed before the check_crls gate, so it still determines status even
    // when check_crls is off.
    #[tokio::test]
    async fn stapled_crls_honored_even_with_check_crls_off() {
        let mut cps = base_cps();
        cps.set_check_crls(false);
        let r = run(&cps, staple_both).await;
        assert!(r.is_ok(), "stapled CRLs should be honored, got {r:?}");
    }

    // Determining some but not all certificates still fails closed.
    #[tokio::test]
    async fn partial_coverage_fails_closed() {
        let r = run(&base_cps(), staple_ca_only).await;
        assert!(is_not_determined(&r), "expected fail-closed, got {r:?}");
    }
}

// Stapled OCSP over a DigiCert-issued *.peg.a2z.com chain. Both responses are CA-signed: the
// responder id is the issuing key's SHA-1 and no responder certificate is embedded, so certval
// verifies each response against the issuer already present in the path. The time of interest is
// pinned inside the responses' early-March-2022 validity window (and the leaf's validity), keeping
// the check deterministic and offline.
#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[tokio::test]
async fn stapled_ocsp_async() {
    use certval::*;

    let der_encoded_ta = include_bytes!("examples/amazon.com/0-ta.der");
    let der_encoded_ca = include_bytes!("examples/amazon.com/1.der");
    let der_encoded_ca_ocsp = include_bytes!("examples/amazon.com/1-ocsp.ocspResp");
    let der_encoded_ee = include_bytes!("examples/amazon.com/2-target.der");
    let der_encoded_ee_ocsp = include_bytes!("examples/amazon.com/2-ocsp.ocspResp");

    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();
    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();

    let mut cert_path = CertificationPath::new(ta, vec![ca], ee);
    cert_path.ocsp_responses[0] = Some(der_encoded_ca_ocsp.to_vec());
    cert_path.ocsp_responses[1] = Some(der_encoded_ee_ocsp.to_vec());

    let mut cps = CertificationPathSettings::new();
    cps.set_require_ta_store(false);
    cps.set_check_crldp_http(false);
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1646567209).unwrap());
    let mut cpr = CertificationPathResults::new();

    let r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
    assert!(
        r.is_ok(),
        "revocation should succeed using stapled CA-signed OCSP responses, got {r:?}"
    );
}

// The no_std variant of `stapled_ocsp_async`, exercising the synchronous `check_revocation`.
#[cfg(all(feature = "revocation", not(feature = "std"), feature = "rsa"))]
#[test]
fn stapled_ocsp() {
    use certval::*;

    let der_encoded_ta = include_bytes!("examples/amazon.com/0-ta.der");
    let der_encoded_ca = include_bytes!("examples/amazon.com/1.der");
    let der_encoded_ca_ocsp = include_bytes!("examples/amazon.com/1-ocsp.ocspResp");
    let der_encoded_ee = include_bytes!("examples/amazon.com/2-target.der");
    let der_encoded_ee_ocsp = include_bytes!("examples/amazon.com/2-ocsp.ocspResp");

    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();
    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();

    let mut cert_path = CertificationPath::new(ta, vec![ca], ee);
    cert_path.ocsp_responses[0] = Some(der_encoded_ca_ocsp.to_vec());
    cert_path.ocsp_responses[1] = Some(der_encoded_ee_ocsp.to_vec());

    let mut cps = CertificationPathSettings::new();
    cps.set_require_ta_store(false);
    cps.set_check_crldp_http(false);
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1646567209).unwrap());
    let mut cpr = CertificationPathResults::new();

    let r = check_revocation_local(&pe, &cps, &cert_path, &mut cpr);
    assert!(
        r.is_ok(),
        "revocation should succeed using stapled CA-signed OCSP responses, got {r:?}"
    );
}

// PKITS 4.4.4 (Invalid Bad CRL Signature Test4): the only CRL covering the end entity is signed
// with a key that is not the issuing CA's, so it cannot be attributed to the issuer and is
// discarded. Nothing else can answer for that certificate, so the run must end at
// RevocationStatusNotDetermined -- the artifact's own signature failure is not the path's verdict
// and must not be reported in its place.
//
// This guards the undetermined outcome rather than reproducing a defect: the tail of
// check_revocation writes RevocationStatusNotDetermined after the discarded CRL either way, so the
// assertions below hold whether or not verify_crl records a status. That is the point -- dropping
// the artifact must not cost the run the answer it would otherwise give. The companion test below
// is the one that fails without the fix.
#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[tokio::test]
async fn unverifiable_crl_leaves_revocation_undetermined() {
    use certval::environment::pki_environment::PkiEnvironment;
    use certval::path_settings::*;
    use certval::validator::path_validator::*;
    use certval::*;

    let der_encoded_ta =
        include_bytes!("examples/PKITS_data_2048/certs/TrustAnchorRootCertificate.crt");
    let der_encoded_ca = include_bytes!("examples/PKITS_data_2048/certs/BadCRLSignatureCACert.crt");
    let der_encoded_ee =
        include_bytes!("examples/PKITS_data_2048/certs/InvalidBadCRLSignatureTest4EE.crt");
    let der_encoded_ta_crl = include_bytes!("examples/PKITS_data_2048/crls/TrustAnchorRootCRL.crl");
    let der_encoded_bad_crl =
        include_bytes!("examples/PKITS_data_2048/crls/BadCRLSignatureCACRL.crl");

    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();
    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();

    let mut cert_path = CertificationPath::new(ta, vec![ca], ee);
    cert_path.crls[0] = Some(der_encoded_ta_crl.to_vec());
    cert_path.crls[1] = Some(der_encoded_bad_crl.to_vec());

    let mut cps = CertificationPathSettings::new();
    cps.set_require_ta_store(false);
    cps.set_check_ocsp_from_aia(false);
    cps.set_check_crldp_http(false);
    // Both certificates are valid 2010-01-01 through 2030-12-31, as is the trust anchor's CRL.
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1647011592).unwrap());

    let mut cpr = CertificationPathResults::new();
    pe.validate_path(&pe, &cps, &cert_path, &mut cpr)
        .expect("PKITS 4.4.4 path should pass basic path validation");
    assert_eq!(
        Some(PathValidationStatus::Valid),
        cpr.get_validation_status()
    );

    let r = check_revocation(&pe, &cps, &cert_path, &mut cpr).await;
    assert_eq!(
        Err(Error::PathValidation(
            PathValidationStatus::RevocationStatusNotDetermined
        )),
        r
    );
    assert_eq!(
        Some(PathValidationStatus::RevocationStatusNotDetermined),
        cpr.get_validation_status()
    );
    // The trust anchor's CRL settled the CA, so the undetermined position is the end entity: index
    // 1 of the intermediates-plus-target array, reported failure-index style with the anchor at 0.
    assert_eq!(Some(2), cpr.get_failure_index());
    let sources = cpr.get_revocation_source().unwrap();
    assert_eq!(RevocationSource::StapledCrl, sources[0]);
    assert_eq!(RevocationSource::None, sources[1]);
}

// A CRL that fails verification is one source declining to answer, not a verdict on the path. When
// a later source does answer, the discarded artifact must leave no trace in the path status: the
// run reports the Valid that path validation established, not a signature failure belonging to an
// artifact that was thrown away.
#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[tokio::test]
async fn unverifiable_crl_does_not_taint_a_later_determination() {
    use certval::environment::pki_environment::PkiEnvironment;
    use certval::path_settings::*;
    use certval::validator::path_validator::*;
    use certval::CrlSourceFolders;
    use certval::*;
    use std::path::PathBuf;

    let der_encoded_ta = include_bytes!("examples/makaan.com/0-ta.der");
    let der_encoded_ca = include_bytes!("examples/makaan.com/1.der");
    let der_encoded_ee = include_bytes!("examples/makaan.com/2-target.der");
    // Signed by a different PKI's CA entirely, so it cannot verify under this issuer's key.
    let der_encoded_bad_crl =
        include_bytes!("examples/PKITS_data_2048/crls/BadCRLSignatureCACRL.crl");

    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();
    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);

    let toi = TimeOfInterest::from_unix_secs(1647011592).unwrap();

    let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    d.push("tests/examples/makaan.com/crls");
    let crl_source = CrlSourceFolders::new(d.as_path().to_str().unwrap());
    crl_source.index_crls(toi).expect("Failed to index CRLs");

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    pe.add_crl_source(Box::new(crl_source));
    pe.add_revocation_cache(Box::new(RevocationCache::new()));

    let mut cert_path = CertificationPath::new(ta, vec![ca], ee);
    // Offered first, ahead of the CRLs in the folder, and discarded when it fails to verify.
    cert_path.crls[1] = Some(der_encoded_bad_crl.to_vec());

    let mut cps = CertificationPathSettings::new();
    cps.set_require_ta_store(false);
    cps.set_check_ocsp_from_aia(false);
    cps.set_check_crldp_http(false);
    cps.set_time_of_interest(toi);

    let mut cpr = CertificationPathResults::new();
    pe.validate_path(&pe, &cps, &cert_path, &mut cpr)
        .expect("Failed to successfully validate path");

    check_revocation(&pe, &cps, &cert_path, &mut cpr)
        .await
        .expect("Failed to successfully check revocation using cached CRLs");
    assert_eq!(
        Some(PathValidationStatus::Valid),
        cpr.get_validation_status()
    );
    // The end entity was settled by a CRL from the folder, not by the discarded stapled artifact.
    let sources = cpr.get_revocation_source().unwrap();
    assert_eq!(RevocationSource::LocalCrl, sources[1]);
}

// The stapled CRL and OCSP vectors are public, so a caller can leave them shorter than the path. A
// position with no entry is treated as having nothing stapled rather than indexed past the end.
#[cfg(feature = "revocation")]
#[test]
fn short_stapled_vectors_read_as_nothing_stapled() {
    use certval::*;

    let der_encoded_ta = include_bytes!("examples/harvard.edu/0-ta.der");
    let der_encoded_ca = include_bytes!("examples/harvard.edu/1.der");
    let der_encoded_ee = include_bytes!("examples/harvard.edu/2-target.der");

    let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();
    let ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    let ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();

    let mut cert_path = CertificationPath::new(ta, vec![ca], ee);
    cert_path.crls = vec![Some(b"not a CRL".to_vec())];
    cert_path.ocsp_responses = vec![];

    let cps = CertificationPathSettings::new();
    let mut cpr = CertificationPathResults::new();
    assert_eq!(
        check_revocation_local(&pe, &cps, &cert_path, &mut cpr),
        Err(Error::PathValidation(
            PathValidationStatus::RevocationStatusNotDetermined
        ))
    );
}

// PS_REVOCATION_CACHE_LIFETIME: a cached determination lasts until the earlier of the CRL's
// nextUpdate and its thisUpdate plus a non-zero lifetime. The makaan.com EE CRL has thisUpdate
// 2022-03-11 07:36:46 (1646984206) and nextUpdate 2022-03-18 07:36:46 (1647589006).
#[cfg(all(feature = "revocation", feature = "std", feature = "rsa"))]
#[test]
fn revocation_cache_lifetime_caps_entries() {
    use certval::*;
    use core::time::Duration;
    use std::path::PathBuf;
    use std::sync::Arc;

    const THIS_UPDATE: u64 = 1646984206;
    const NEXT_UPDATE: u64 = 1647589006;
    const DAY: u64 = 24 * 60 * 60;

    let der_encoded_ta = include_bytes!("examples/makaan.com/0-ta.der");
    let der_encoded_ca = include_bytes!("examples/makaan.com/1.der");
    let der_encoded_ee = include_bytes!("examples/makaan.com/2-target.der");

    let mut ca = PDVCertificate::try_from(der_encoded_ca.as_slice()).unwrap();
    ca.parse_extensions(EXTS_OF_INTEREST);
    let mut ee = PDVCertificate::try_from(der_encoded_ee.as_slice()).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);

    let mut d = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    d.push("tests/examples/makaan.com/crls");
    let toi = TimeOfInterest::from_unix_secs(1647011592).unwrap();

    // Runs one validation with the given lifetime and returns the cache it populated.
    let populate = |lifetime: Option<Duration>| {
        let ta = PDVTrustAnchorChoice::try_from(der_encoded_ta.as_slice()).unwrap();
        let cert_path = CertificationPath::new(ta, vec![ca.clone()], ee.clone());

        let crl_source = CrlSourceFolders::new(d.as_path().to_str().unwrap());
        crl_source.index_crls(toi).unwrap();
        let cache = Arc::new(RevocationCache::new());

        let mut pe = PkiEnvironment::new();
        pe.populate_5280_pki_environment();
        pe.add_crl_source(Box::new(crl_source));
        pe.add_revocation_cache(Box::new(Arc::clone(&cache)));

        let mut cps = CertificationPathSettings::new();
        cps.set_require_ta_store(false);
        cps.set_check_ocsp_from_aia(false);
        cps.set_check_crldp_http(false);
        cps.set_time_of_interest(toi);
        if let Some(lifetime) = lifetime {
            cps.set_revocation_cache_lifetime(lifetime);
        }
        let mut cpr = CertificationPathResults::new();
        pe.validate_path(&pe, &cps, &cert_path, &mut cpr).unwrap();
        check_revocation_local(&pe, &cps, &cert_path, &mut cpr).unwrap();
        cache
    };
    let issuer: &dyn SubjectNameAndKey = ca.decoded();
    let status_at = |cache: &RevocationCache, secs: u64| {
        cache.get_status(&ee, issuer, TimeOfInterest::from_unix_secs(secs).unwrap())
    };

    // Default (zero): no bound, so the entry lasts until nextUpdate.
    let cache = populate(None);
    assert_eq!(
        PathValidationStatus::Valid,
        status_at(&cache, NEXT_UPDATE - 1)
    );
    assert_eq!(
        PathValidationStatus::RevocationStatusNotDetermined,
        status_at(&cache, NEXT_UPDATE)
    );

    // 24 hours: the entry expires a day after thisUpdate, six days before nextUpdate.
    let cache = populate(Some(Duration::from_secs(DAY)));
    assert_eq!(
        PathValidationStatus::Valid,
        status_at(&cache, THIS_UPDATE + DAY - 1)
    );
    assert_eq!(
        PathValidationStatus::RevocationStatusNotDetermined,
        status_at(&cache, THIS_UPDATE + DAY)
    );

    // A lifetime past nextUpdate leaves nextUpdate in charge.
    let cache = populate(Some(Duration::from_secs(30 * DAY)));
    assert_eq!(
        PathValidationStatus::Valid,
        status_at(&cache, NEXT_UPDATE - 1)
    );
    assert_eq!(
        PathValidationStatus::RevocationStatusNotDetermined,
        status_at(&cache, NEXT_UPDATE)
    );
}

// A stapled OCSP response that cannot settle a certificate's status does not hide a stapled CRL for
// the same certificate: the CRL is tried next, in both the asynchronous and the local check.
#[cfg(all(feature = "std", feature = "rsa"))]
mod stapled_ocsp_then_crl {
    use certval::*;

    const TA: &[u8] = include_bytes!("examples/harvard.edu/0-ta.der");
    const CA: &[u8] = include_bytes!("examples/harvard.edu/1.der");
    const CA_CRL: &[u8] = include_bytes!("examples/harvard.edu/1-crl.crl");
    const EE: &[u8] = include_bytes!("examples/harvard.edu/2-target.der");
    const EE_CRL: &[u8] = include_bytes!("examples/harvard.edu/2-crl.crl");
    const TOI: u64 = 1646567209;

    fn environment() -> PkiEnvironment {
        let mut pe = PkiEnvironment::new();
        pe.populate_5280_pki_environment();
        pe
    }

    /// Both CRLs stapled, plus an OCSP response for the end entity that does not decode.
    fn path() -> CertificationPath {
        let ta = PDVTrustAnchorChoice::try_from(TA).unwrap();
        let mut ca = PDVCertificate::try_from(CA).unwrap();
        ca.parse_extensions(EXTS_OF_INTEREST);
        let mut ee = PDVCertificate::try_from(EE).unwrap();
        ee.parse_extensions(EXTS_OF_INTEREST);
        let mut path = CertificationPath::new(ta, vec![ca], ee);
        path.crls[0] = Some(CA_CRL.to_vec());
        path.crls[1] = Some(EE_CRL.to_vec());
        path.ocsp_responses[1] = Some(vec![0x30, 0x00]);
        path
    }

    fn settings() -> CertificationPathSettings {
        let mut cps = CertificationPathSettings::new();
        cps.set_require_ta_store(false);
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(TOI).unwrap());
        cps.set_check_ocsp_from_aia(false);
        cps.set_check_crldp_http(false);
        cps
    }

    #[tokio::test]
    async fn an_unusable_stapled_ocsp_response_falls_through_to_the_stapled_crl() {
        let pe = environment();
        let path = path();
        let mut cpr = CertificationPathResults::new();
        let r = check_revocation(&pe, &settings(), &path, &mut cpr).await;
        assert!(
            r.is_ok(),
            "the stapled CRL should settle the end entity, got {r:?}"
        );
        let sources = cpr.get_revocation_source().unwrap();
        assert_eq!(RevocationSource::StapledCrl, sources[1]);

        let mut cpr = CertificationPathResults::new();
        let r = check_revocation_local(&pe, &settings(), &path, &mut cpr);
        assert!(r.is_ok(), "the local check should agree, got {r:?}");
        assert_eq!(
            RevocationSource::StapledCrl,
            cpr.get_revocation_source().unwrap()[1]
        );
    }
}
