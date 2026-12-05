//! A path found and not validated is still counted as found, once.
//!
//! The defect this was written for: dynamic path building validates a target more than once, each
//! pass offering the paths through what it fetched, and a chain counted twice made a run announce
//! more paths than it found -- a desktop run reported ten paths where the same material yielded five
//! in the browser (fixed in `4cf9a933`). The condition it needed is an early exit: with
//! `validate_all` off, validation stops at the first success, so any candidate after it goes
//! unreached, and recording a chain only where it was *validated* missed exactly those.
//!
//! Remembering which paths were tried across passes is now certval's: a `BuildAndValidate` run
//! validates and reports each path at most once however many passes offer it, and its tests pin
//! that. Each call here is a run of its own, so what is left to pin on pittv3's side is the counting:
//! the unreached candidate is counted as found, once, and only the validated path is reported.
#![cfg(all(feature = "std", feature = "rsa"))]

use certval::*;
use ciborium::de::from_reader;
use pittv3_lib::stats::PathValidationStats;
use pittv3_lib::std_utils::{validate_cert_bytes, ValidateOpts};

/// Inside the baked end entity's validity window (2021-12-13 .. 2022-12-12), so the run judges the
/// material rather than the calendar. Pinned for the same reason the PKITS tests pin theirs: a real
/// end entity expires, and a test that reads "now" stops testing what it was written for.
const TOI: u64 = 1_654_041_600; // 2022-06-01T00:00:00Z

/// The one baked end entity with more than one route to an anchor, which is what the defect needed.
const MULTI_PATH_EE: &str = "twitter.com.der";

fn settings() -> CertificationPathSettings {
    let mut cps = CertificationPathSettings::new();
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(TOI).unwrap());
    // No revocation: this is about counting chains, and a fetch would make the test depend on a
    // responder still answering for certificates this old.
    cps.set_check_revocation_status(false);
    cps
}

/// The Web PKI material the `options_no_std` and `options_std_app` entry points embed.
fn environment(cps: &CertificationPathSettings) -> PkiEnvironment {
    let mut cert_source =
        CertSource::new_from_cbor(include_bytes!("../resources/ca.cbor").as_slice()).unwrap();
    cert_source.initialize(cps).unwrap();
    let mut ta_store = TaSource::new_from_cbor(include_bytes!("../resources/ta.cbor")).unwrap();
    ta_store.initialize().unwrap();

    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(ta_store));
    pe.set_certificate_source(cert_source);
    pe
}

fn multi_path_target() -> (String, Vec<u8>) {
    let bap: BuffersAndPaths =
        from_reader(include_bytes!("../resources/ee.cbor").as_slice()).unwrap();
    bap.buffers
        .iter()
        .find(|cf| cf.filename.ends_with(MULTI_PATH_EE))
        .map(|cf| (cf.filename.clone(), cf.bytes.clone()))
        .unwrap_or_else(|| panic!("the embedded end entity store must hold {MULTI_PATH_EE}"))
}

#[test]
fn an_unreached_candidate_is_counted_as_found_once() {
    let cps = settings();
    let mut pe = environment(&cps);
    // Stops at the first valid path, leaving the second candidate unreached -- the state the
    // defect needed, and the default a run uses unless asked for every path.
    let opts = ValidateOpts {
        validate_all: false,
        ..Default::default()
    };
    let (name, bytes) = multi_path_target();

    let mut stats = PathValidationStats::default();
    let _ = tokio_test::block_on(validate_cert_bytes(
        &mut pe, &cps, &name, &bytes, &mut stats, &opts,
    ));

    assert!(
        stats.valid_paths_per_target > 0,
        "a path has to validate for the run to stop early; without that this test proves nothing"
    );

    let found = stats.paths_per_target;
    assert!(
        found > 1,
        "the target must offer more than one candidate or the early exit has nothing to skip, got {found}"
    );
    // Stopped at the first valid path: one reported, the rest found and not reached.
    assert_eq!(stats.path_reports.len(), 1);
    assert_eq!(
        stats.valid_paths_per_target + stats.invalid_paths_per_target,
        1
    );
}
