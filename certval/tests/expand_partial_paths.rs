//! `CertSource::expand_partial_paths` against a full `find_all_partial_paths` over the same
//! certificates.
//!
//! The PKITS certificates are a pool with path length constraints, name constraints, re-keyed and
//! self-issued CAs, and certificates that share a subject name, so the partial paths they produce
//! exercise every check the builder makes. Each test builds part of the pool in full, appends the
//! rest, expands, and compares the result with a full build of the same certificates. Partial
//! paths are compared as chains of certificates, by content: a path names certificates by their
//! position in one pool, which depends on the order they were pushed in, and the order among paths
//! of equal length is not meaningful.

#![cfg(all(feature = "std", feature = "rsa"))]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use certval::*;

const CERTS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/examples/PKITS_data_2048/certs"
);
const TA: &[u8] = include_bytes!("examples/PKITS_data_2048/certs/TrustAnchorRootCertificate.crt");

/// Inside every PKITS certificate's validity period (2010 to 2030).
const TIME_OF_INTEREST: u64 = 1_577_836_800; // 2020-01-01

fn settings() -> CertificationPathSettings {
    let mut cps = CertificationPathSettings::new();
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(TIME_OF_INTEREST).unwrap());
    cps
}

fn environment() -> PkiEnvironment {
    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    let mut tas = TaSource::new();
    tas.push(CertFile {
        filename: "TrustAnchorRootCertificate.crt".to_string(),
        bytes: TA.to_vec(),
    });
    tas.initialize().unwrap();
    pe.add_trust_anchor_source(Box::new(tas));
    pe
}

/// The PKITS certificate files, sorted by name.
fn files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(CERTS)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "crt"))
        .collect();
    files.sort();
    files
}

fn push_all(source: &mut CertSource, files: &[PathBuf]) {
    for file in files {
        source.push(CertFile {
            filename: file.file_name().unwrap().to_string_lossy().into_owned(),
            bytes: std::fs::read(file).unwrap(),
        });
    }
}

/// A source's partial paths as chains of certificates: for each length, each issuer key's paths
/// with every position replaced by the certificate there, as a set.
type Chains = Vec<BTreeMap<String, BTreeSet<Vec<Vec<u8>>>>>;

fn chains(source: &CertSource) -> Chains {
    source
        .partial_paths()
        .iter()
        .map(|row| {
            row.iter()
                .map(|(key, paths)| {
                    let paths = paths
                        .iter()
                        .map(|path| {
                            path.iter()
                                .map(|i| source.buffer_at(*i).unwrap().bytes.clone())
                                .collect()
                        })
                        .collect();
                    (key.clone(), paths)
                })
                .collect()
        })
        .collect()
}

/// The chains a full build finds over `files`, pushed in that order.
fn full_build(pe: &PkiEnvironment, cps: &CertificationPathSettings, files: &[PathBuf]) -> Chains {
    let mut source = CertSource::new();
    push_all(&mut source, files);
    source.initialize(cps).unwrap();
    source.find_all_partial_paths(pe, cps);
    chains(&source)
}

/// The chains found by building `files[..split]` in full, appending the rest, and expanding.
fn expanded(
    pe: &PkiEnvironment,
    cps: &CertificationPathSettings,
    files: &[PathBuf],
    split: usize,
) -> Chains {
    let mut source = CertSource::new();
    push_all(&mut source, &files[..split]);
    source.initialize(cps).unwrap();
    source.find_all_partial_paths(pe, cps);
    push_all(&mut source, &files[split..]);
    source.initialize(cps).unwrap();
    source.expand_partial_paths(pe, cps);
    chains(&source)
}

/// The number of paths in `chains`, to show a comparison is not between two empty graphs.
fn count(chains: &Chains) -> usize {
    chains
        .iter()
        .flat_map(|row| row.values())
        .map(BTreeSet::len)
        .sum()
}

#[test]
fn expanding_matches_a_full_build_wherever_the_pool_is_split() {
    let pe = environment();
    let cps = settings();
    let ascending = files();
    let mut descending = ascending.clone();
    descending.reverse();
    for order in [&ascending, &descending] {
        let expected = full_build(&pe, &cps, order);
        assert!(count(&expected) > 100, "PKITS yields a substantial graph");
        for split in [1, 40, order.len() / 2, order.len() - 1] {
            assert_eq!(
                expected,
                expanded(&pe, &cps, order, split),
                "expanding after the first {split} of {} certificates",
                order.len()
            );
        }
    }
}

/// The certificates' order does not matter: expanding after pushing them one way gives the chains a
/// full build finds after pushing them the other way.
#[test]
fn expanding_matches_a_full_build_of_the_same_certificates_in_another_order() {
    let pe = environment();
    let cps = settings();
    let ascending = files();
    let mut descending = ascending.clone();
    descending.reverse();
    assert_eq!(
        full_build(&pe, &cps, &descending),
        expanded(&pe, &cps, &ascending, ascending.len() / 2)
    );
}

#[test]
fn expanding_twice_matches_a_full_build() {
    let pe = environment();
    let cps = settings();
    let files = files();
    let (first, second) = (files.len() / 3, 2 * files.len() / 3);

    let mut source = CertSource::new();
    push_all(&mut source, &files[..first]);
    source.initialize(&cps).unwrap();
    source.find_all_partial_paths(&pe, &cps);
    push_all(&mut source, &files[first..second]);
    source.initialize(&cps).unwrap();
    source.expand_partial_paths(&pe, &cps);
    push_all(&mut source, &files[second..]);
    source.initialize(&cps).unwrap();
    source.expand_partial_paths(&pe, &cps);

    assert_eq!(full_build(&pe, &cps, &files), chains(&source));
}

#[test]
fn expanding_with_nothing_appended_changes_nothing() {
    let pe = environment();
    let cps = settings();
    let files = files();

    let mut source = CertSource::new();
    push_all(&mut source, &files);
    source.initialize(&cps).unwrap();
    source.find_all_partial_paths(&pe, &cps);
    let before = source.partial_paths().clone();

    source.expand_partial_paths(&pe, &cps);
    assert_eq!(&before, source.partial_paths());

    // Certificates the pool already holds, under other names, are not appended.
    let len = source.len();
    for file in &files[..10] {
        source.push(CertFile {
            filename: format!("again/{}", file.display()),
            bytes: std::fs::read(file).unwrap(),
        });
    }
    assert_eq!(len, source.len());
    source.initialize(&cps).unwrap();
    source.expand_partial_paths(&pe, &cps);
    assert_eq!(&before, source.partial_paths());
}

#[test]
fn expanding_a_source_never_built_builds_it_in_full() {
    let pe = environment();
    let cps = settings();
    let files = files();

    let mut source = CertSource::new();
    push_all(&mut source, &files);
    source.initialize(&cps).unwrap();
    source.expand_partial_paths(&pe, &cps);

    assert_eq!(full_build(&pe, &cps, &files), chains(&source));
}

/// A store read back from CBOR carries its partial paths, so certificates appended to it are
/// expanded from there rather than the whole pool rebuilt.
#[test]
fn expanding_a_store_read_from_cbor_matches_a_full_build() {
    let pe = environment();
    let cps = settings();
    let files = files();
    let split = files.len() / 2;

    let mut store = CertSource::new();
    push_all(&mut store, &files[..split]);
    store.initialize(&cps).unwrap();
    store.find_all_partial_paths(&pe, &cps);
    let cbor = store
        .serialize(CertificationPathBuilderFormats::Cbor)
        .unwrap();

    let mut source = CertSource::new_from_cbor(&cbor).unwrap();
    push_all(&mut source, &files[split..]);
    source.initialize(&cps).unwrap();
    source.expand_partial_paths(&pe, &cps);

    assert_eq!(full_build(&pe, &cps, &files), chains(&source));
}

/// After `clear_paths` there is nothing to extend, so expanding builds in full.
#[test]
fn expanding_after_clear_paths_builds_in_full() {
    let pe = environment();
    let cps = settings();
    let files = files();

    let mut source = CertSource::new();
    push_all(&mut source, &files);
    source.initialize(&cps).unwrap();
    source.find_all_partial_paths(&pe, &cps);
    source.clear_paths();
    assert_eq!(0, count(&chains(&source)));

    source.expand_partial_paths(&pe, &cps);
    assert_eq!(full_build(&pe, &cps, &files), chains(&source));
}

/// A cross-certificate appended to a pool: Google's WE1 is issued by GTS Root R4, and GTS Root R4
/// is also certified by GlobalSign Root CA. With both roots as anchors, WE1 has a path of its own
/// (issued by an anchor) and a longer one through the cross-certificate, so appending either
/// certificate after the other gives an existing certificate a path through a new issuer.
/// (The chain of the `eca.orc.com` server certificate, collected 2026-12.)
#[test]
fn expanding_through_a_cross_certificate_matches_a_full_build() {
    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/examples/orc_cross");
    let read = |name: &str| std::fs::read(format!("{DIR}/{name}")).unwrap();
    let we1 = PathBuf::from(format!("{DIR}/WE1.der"));
    let cross = PathBuf::from(format!("{DIR}/GTS_Root_R4_by_GlobalSign_Root_CA.der"));

    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    let mut tas = TaSource::new();
    for name in ["GTS_Root_R4.der", "GlobalSign_Root_CA.der"] {
        tas.push(CertFile {
            filename: name.to_string(),
            bytes: read(name),
        });
    }
    tas.initialize().unwrap();
    pe.add_trust_anchor_source(Box::new(tas));

    // Inside every certificate's validity: the cross-certificate expires first, 2028-01-28.
    let mut cps = CertificationPathSettings::new();
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1_780_272_000).unwrap()); // 2026-06-01

    for order in [
        vec![we1.clone(), cross.clone()],
        vec![cross.clone(), we1.clone()],
    ] {
        let expected = full_build(&pe, &cps, &order);
        let we1_der = std::fs::read(&we1).unwrap();
        let rows_ending_at_we1 = expected
            .iter()
            .filter(|row| {
                row.values()
                    .flatten()
                    .any(|chain| chain.last() == Some(&we1_der))
            })
            .count();
        assert_eq!(
            2, rows_ending_at_we1,
            "WE1 has a path from GTS Root R4 and a longer one through the cross-certificate"
        );
        assert_eq!(expected, expanded(&pe, &cps, &order, 1));
    }
}
