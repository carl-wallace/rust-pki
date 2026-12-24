// `BuildAndValidate` and its one-target shortcut `build_and_validate`, driven by a fetcher that
// serves fixtures instead of the network. The loop and per-target attempt underneath are
// crate-private; their own tests are at the bottom of `src/validator/dynamic_build.rs`.
//
// The amazon.com chain is DigiCert Global Root G2 -> DigiCert Global CA G2 -> *.peg.a2z.com, and
// the end entity's AIA names the intermediate at a caIssuers URI. Starting from the anchor and the
// end entity alone, a path exists only once that URI has been fetched, so the loop has to fetch on
// its second pass and settle there. The time of interest is the one the stapled OCSP test uses,
// inside the end entity's validity, and revocation checking is off so nothing reaches for the
// network.

#![cfg(all(feature = "remote", feature = "rsa"))]

use std::collections::BTreeMap;

use certval::*;

const CA_ISSUERS_URI: &str = "http://cacerts.digicert.com/DigiCertGlobalCAG2.crt";
const TA: &[u8] = include_bytes!("examples/amazon.com/0-ta.der");
const CA: &[u8] = include_bytes!("examples/amazon.com/1.der");
const EE: &[u8] = include_bytes!("examples/amazon.com/2-target.der");

/// Serves what `responses` maps each URI to, records every URI it is asked for, and fails every
/// fetch when `fail` is set, after serving when `serve_then_fail` is also set.
#[derive(Default)]
struct StubFetcher {
    responses: BTreeMap<String, Vec<u8>>,
    requested: Vec<String>,
    fail: bool,
    serve_then_fail: bool,
}

impl CertificateFetcher for StubFetcher {
    async fn fetch(
        &mut self,
        _pe: &PkiEnvironment,
        uris: &[String],
        cert_source: &mut CertSource,
    ) -> Result<()> {
        self.requested.extend(uris.iter().cloned());
        if self.fail && !self.serve_then_fail {
            return Err(Error::Unrecognized);
        }
        for uri in uris {
            if let Some(bytes) = self.responses.get(uri) {
                cert_source.push(CertFile {
                    filename: uri.clone(),
                    bytes: bytes.clone(),
                });
            }
        }
        if self.fail {
            return Err(Error::Unrecognized);
        }
        Ok(())
    }
}

fn serving_the_intermediate() -> StubFetcher {
    StubFetcher {
        responses: BTreeMap::from([(CA_ISSUERS_URI.to_string(), CA.to_vec())]),
        ..Default::default()
    }
}

fn settings() -> CertificationPathSettings {
    let mut cps = CertificationPathSettings::new();
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1646567209).unwrap());
    cps.set_check_revocation_status(false);
    cps
}

fn environment() -> PkiEnvironment {
    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    let mut ta_source = TaSource::new();
    ta_source.push(CertFile {
        filename: "0-ta.der".to_string(),
        bytes: TA.to_vec(),
    });
    ta_source.initialize().unwrap();
    pe.add_trust_anchor_source(Box::new(ta_source));
    pe
}

fn target() -> PDVCertificate {
    let mut ee = PDVCertificate::try_from(EE).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);
    ee
}

/// A pool holding `bytes`, parsed and searched as the loop expects to find it.
fn pool_of(pe: &PkiEnvironment, cps: &CertificationPathSettings, bytes: &[u8]) -> CertSource {
    let mut cert_source = CertSource::new();
    cert_source.push(CertFile {
        filename: "pooled.der".to_string(),
        bytes: bytes.to_vec(),
    });
    cert_source.initialize(cps).unwrap();
    cert_source.find_all_partial_paths(pe, cps);
    cert_source
}

/// An environment with `cert_source` registered, for building against it directly.
fn environment_with(cert_source: CertSource) -> PkiEnvironment {
    let mut pe = environment();
    pe.set_certificate_source(cert_source);
    pe
}

#[tokio::test]
async fn fetches_the_missing_intermediate_and_validates() {
    let cps = settings();
    let mut pe = environment_with(CertSource::new());
    let mut fetcher = serving_the_intermediate();

    let found = build_and_validate(
        &mut pe,
        &cps,
        &target(),
        StopAt::FirstValid,
        &mut NoStapler,
        &mut fetcher,
    )
    .await;

    assert!(
        found.is_valid(),
        "expected a valid path, tried {}",
        found.tried.len()
    );
    assert_eq!(found.valid_path().unwrap().path.intermediates.len(), 1);
    assert_eq!(fetcher.requested, vec![CA_ISSUERS_URI.to_string()]);
    assert_eq!(
        found.summary.unwrap(),
        DynamicBuildSummary {
            attempts: 2,
            uris_requested: 1,
            certificates_added: 1,
            stop: DynamicBuildStop::Definitive,
        }
    );
    // The source stays registered, holding what was fetched, so the path builds from it directly.
    let mut paths = vec![];
    pe.get_paths_for_target(&target(), &mut paths, 0, cps.get_time_of_interest())
        .unwrap();
    assert_eq!(paths.len(), 1);
}

/// Never finishes a fetch, so a run using it can only end by being dropped.
struct NeverFinishes;

impl CertificateFetcher for NeverFinishes {
    async fn fetch(
        &mut self,
        _pe: &PkiEnvironment,
        _uris: &[String],
        _cert_source: &mut CertSource,
    ) -> Result<()> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn a_run_dropped_mid_fetch_leaves_the_source_registered() {
    // The pool holds only the target, so the first pass finds no path and the run fetches the
    // target's caIssuers URI, where it waits until the timeout drops it.
    let cps = settings();
    let mut pe = environment();
    let pool = pool_of(&pe, &cps, EE);
    pe.set_certificate_source(pool);

    let target = target();
    let (mut stapler, mut fetcher) = (NoStapler, NeverFinishes);
    let run = build_and_validate(
        &mut pe,
        &cps,
        &target,
        StopAt::FirstValid,
        &mut stapler,
        &mut fetcher,
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(200), run)
            .await
            .is_err()
    );

    assert_eq!(pe.certificate_source().map(CertSource::len), Some(1));
}

#[tokio::test]
async fn exhausted_keeps_fetching_after_a_valid_path() {
    // The pool already holds the intermediate, so the first pass validates the path. Under
    // `FirstValid` that would settle the target with nothing fetched (see
    // `settles_without_fetching_when_the_pool_already_has_the_path`); under `Exhausted` the loop
    // fetches the target's caIssuers URI as well. That serves the intermediate the pool already holds,
    // which adds nothing, so the loop stops there.
    let cps = settings();
    let mut pe = environment_with(pool_of(&environment(), &cps, CA));
    let mut fetcher = serving_the_intermediate();

    let found = build_and_validate(
        &mut pe,
        &cps,
        &target(),
        StopAt::Exhausted,
        &mut NoStapler,
        &mut fetcher,
    )
    .await;

    assert!(found.is_valid());
    assert_eq!(found.tried.len(), 1);
    assert_eq!(fetcher.requested, vec![CA_ISSUERS_URI.to_string()]);
    assert_eq!(found.summary.unwrap().attempts, 1);
    assert_eq!(found.summary.unwrap().stop, DynamicBuildStop::NothingAdded);
}

#[tokio::test]
async fn the_fetched_certificate_limit_counts_only_what_the_run_fetched() {
    // The pool starts with `pooled` certificates; the target's caIssuers URI serves the intermediate.
    async fn run(pooled: &[u8], limit: u64) -> (BuildOutcome, Vec<String>) {
        let mut cps = settings();
        cps.set_max_aia_sia_certs(limit);
        let mut pe = environment();
        let mut pool = CertSource::new();
        if !pooled.is_empty() {
            pool = pool_of(&pe, &cps, pooled);
        }
        pe.set_certificate_source(pool);
        let mut fetcher = serving_the_intermediate();
        let found = build_and_validate(
            &mut pe,
            &cps,
            &target(),
            StopAt::FirstValid,
            &mut NoStapler,
            &mut fetcher,
        )
        .await;
        (found, fetcher.requested)
    }

    // At zero, the check before the first fetch stops the run, so nothing is fetched.
    let (found, requested) = run(&[], 0).await;
    assert!(!found.is_valid());
    assert!(requested.is_empty());
    assert_eq!(found.summary.unwrap().stop, DynamicBuildStop::FetchLimit);

    // A pool that already holds as many certificates as the limit still fetches: only what the run
    // adds counts, so a large merged store does not stop dynamic building before it starts.
    let (found, requested) = run(EE, 1).await;
    assert!(found.is_valid());
    assert_eq!(requested, vec![CA_ISSUERS_URI.to_string()]);
    assert_eq!(found.summary.unwrap().stop, DynamicBuildStop::Definitive);
}

#[tokio::test]
async fn stops_when_a_fetch_adds_nothing() {
    let cps = settings();
    let mut pe = environment_with(CertSource::new());
    let mut fetcher = StubFetcher::default();

    let found = build_and_validate(
        &mut pe,
        &cps,
        &target(),
        StopAt::FirstValid,
        &mut NoStapler,
        &mut fetcher,
    )
    .await;

    assert!(!found.is_valid());
    assert!(found.tried.is_empty());
    assert_eq!(found.summary.unwrap().attempts, 1);
    assert_eq!(found.summary.unwrap().stop, DynamicBuildStop::NothingAdded);
    assert_eq!(fetcher.requested, vec![CA_ISSUERS_URI.to_string()]);
}

#[tokio::test]
async fn stops_on_a_failed_fetch() {
    let cps = settings();
    let mut pe = environment_with(CertSource::new());
    let mut fetcher = StubFetcher {
        fail: true,
        ..serving_the_intermediate()
    };

    let found = build_and_validate(
        &mut pe,
        &cps,
        &target(),
        StopAt::FirstValid,
        &mut NoStapler,
        &mut fetcher,
    )
    .await;

    assert!(!found.is_valid());
    assert_eq!(
        found.summary.unwrap().stop,
        DynamicBuildStop::FetchFailed(Error::Unrecognized)
    );
}

#[tokio::test]
async fn a_fetch_that_fails_after_adding_leaves_the_pool_parsed_and_searched() {
    // The fetcher appends the intermediate and then reports failure. The loop stops on the failure,
    // but the pool it hands back has the intermediate parsed and its partial path found, so the pool
    // on its own is enough to build the path: it can be serialized as a store.
    let cps = settings();
    let mut pe = environment_with(CertSource::new());
    let mut fetcher = StubFetcher {
        fail: true,
        serve_then_fail: true,
        ..serving_the_intermediate()
    };

    let found = build_and_validate(
        &mut pe,
        &cps,
        &target(),
        StopAt::FirstValid,
        &mut NoStapler,
        &mut fetcher,
    )
    .await;

    assert_eq!(
        found.summary.unwrap().stop,
        DynamicBuildStop::FetchFailed(Error::Unrecognized)
    );
    assert_eq!(found.summary.unwrap().certificates_added, 1);
    let cert_source = pe.take_certificate_source().unwrap();
    assert_eq!(cert_source.num_certs(), 1);
    let pe = environment_with(cert_source);
    let mut paths = vec![];
    pe.get_paths_for_target(&target(), &mut paths, 0, cps.get_time_of_interest())
        .unwrap();
    assert_eq!(paths.len(), 1);
}

#[tokio::test]
async fn settles_without_fetching_when_the_pool_already_has_the_path() {
    let cps = settings();
    let mut pe = environment_with(pool_of(&environment(), &cps, CA));
    let mut fetcher = serving_the_intermediate();

    let found = build_and_validate(
        &mut pe,
        &cps,
        &target(),
        StopAt::FirstValid,
        &mut NoStapler,
        &mut fetcher,
    )
    .await;

    assert!(found.is_valid());
    assert!(fetcher.requested.is_empty());
    assert_eq!(found.summary.unwrap().attempts, 1);
    assert_eq!(found.summary.unwrap().stop, DynamicBuildStop::Definitive);
}

#[tokio::test]
async fn a_target_rejected_while_building_is_settled() {
    // A time of interest after the end entity expired: the builder rejects the target itself, which
    // no fetch can change, so nothing is fetched.
    let mut cps = settings();
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1700000000).unwrap());
    let mut pe = environment_with(CertSource::new());
    let mut fetcher = serving_the_intermediate();

    let found = build_and_validate(
        &mut pe,
        &cps,
        &target(),
        StopAt::FirstValid,
        &mut NoStapler,
        &mut fetcher,
    )
    .await;

    assert!(matches!(
        found.target_rejected,
        Some(Error::PathValidation(_))
    ));
    assert!(found.tried.is_empty());
    assert!(fetcher.requested.is_empty());
    assert_eq!(found.summary.unwrap().stop, DynamicBuildStop::Definitive);
}

#[tokio::test]
async fn the_http_fetcher_adds_the_download_folder_once_and_writes_no_unchanged_state() {
    // No URIs are fetched, so nothing goes to the network; what is exercised is the pickup of what an
    // earlier run left in the folder, and that a fetch which changes no state writes no state file.
    let cps = settings();
    let pe = environment();
    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("1.der"), CA).unwrap();
    let folder_name = folder.path().to_str().unwrap();

    let mut fetcher = HttpCertificateFetcher::with_download_folder(&cps, folder_name, true);
    let mut cert_source = CertSource::new();
    fetcher.add_downloaded_certs(&pe, &mut cert_source);
    assert_eq!(cert_source.len(), 1);
    fetcher.add_downloaded_certs(&pe, &mut cert_source);
    assert_eq!(cert_source.len(), 1);

    fetcher.fetch(&pe, &[], &mut cert_source).await.unwrap();
    assert_eq!(cert_source.len(), 1);
    assert!(!std::path::Path::new(&last_modified_map_file(folder_name)).exists());
    assert!(!std::path::Path::new(&uri_blocklist_file(folder_name)).exists());

    // Turned off, the folder is not read at all.
    let mut fetcher = HttpCertificateFetcher::with_download_folder(&cps, folder_name, false);
    let mut cert_source = CertSource::new();
    fetcher.add_downloaded_certs(&pe, &mut cert_source);
    assert!(cert_source.is_empty());
}

#[tokio::test]
async fn the_http_fetcher_keeps_blocklist_entries_added_during_a_run() {
    // CRL retrieval records a dead distribution point straight to the blocklist file between
    // fetches. A fetch that blocklists a URI of its own writes the whole file, and once wrote it from
    // the copy it read at construction, which erased such entries.
    let cps = settings();
    let pe = environment();
    let folder = tempfile::tempdir().unwrap();
    let folder_name = folder.path().to_str().unwrap();
    let blocklist_file = uri_blocklist_file(folder_name);

    let mut fetcher = HttpCertificateFetcher::with_download_folder(&cps, folder_name, false);
    let dead_crl_dp = "http://crl.invalid/dead.crl";
    add_to_blocklist_file(
        &blocklist_file,
        dead_crl_dp,
        std::time::Duration::from_secs(3600),
    );

    // Port 9 (discard) on the loopback address: refused at once, so the fetch blocklists it and
    // writes the file.
    let dead_aia = "http://127.0.0.1:9/ca.p7c".to_string();
    let mut cert_source = CertSource::new();
    fetcher
        .fetch(&pe, core::slice::from_ref(&dead_aia), &mut cert_source)
        .await
        .unwrap();
    let blocklist = read_blocklist(&blocklist_file);
    assert!(blocklist.contains_key(&dead_aia));
    assert!(blocklist.contains_key(dead_crl_dp));
}

#[tokio::test]
async fn the_in_memory_http_fetcher_reads_and_writes_nothing() {
    // With no folder there is nothing to pick up and nowhere to save state. The old loop, given no
    // folder, wrote its state files into the working directory, which is where the final checks
    // look. An empty folder name gives the same fetcher, and asking for the pickup changes nothing.
    let cps = settings();
    let pe = environment();
    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join("1.der"), CA).unwrap();

    for mut fetcher in [
        HttpCertificateFetcher::new(&cps),
        HttpCertificateFetcher::with_download_folder(&cps, "", false),
        HttpCertificateFetcher::with_download_folder(&cps, "", true),
    ] {
        let mut cert_source = CertSource::new();
        fetcher.add_downloaded_certs(&pe, &mut cert_source);
        fetcher.fetch(&pe, &[], &mut cert_source).await.unwrap();
        assert!(cert_source.is_empty());
    }
    assert!(!std::path::Path::new(&last_modified_map_file("")).exists());
    assert!(!std::path::Path::new(&uri_blocklist_file("")).exists());
}

// ---- BuildAndValidate ----

/// What an observer saw, reduced to what two runs can be compared on.
#[derive(Debug, Default, PartialEq)]
struct Seen {
    /// (target, index, intermediates, valid) for each validated path, in order.
    paths: Vec<(usize, usize, usize, bool)>,
    no_paths: Vec<usize>,
    rejected: Vec<usize>,
}

impl Seen {
    fn path(&mut self, r: &PathRecord<'_>) {
        self.paths.push((
            r.target,
            r.index,
            r.path.intermediates.len(),
            r.outcome.is_ok(),
        ));
    }
}

impl BuildObserver for Seen {
    async fn path(&mut self, _pe: &PkiEnvironment, r: &PathRecord<'_>) {
        Seen::path(self, r)
    }
    fn no_paths(&mut self, _pe: &PkiEnvironment, target: usize, _error: Option<&Error>) {
        self.no_paths.push(target)
    }
    fn rejected(&mut self, target: usize, _error: &Error) {
        self.rejected.push(target)
    }
}

impl LocalBuildObserver for Seen {
    fn path(&mut self, _pe: &PkiEnvironment, r: &PathRecord<'_>) {
        Seen::path(self, r)
    }
    fn no_paths(&mut self, _pe: &PkiEnvironment, target: usize, _error: Option<&Error>) {
        self.no_paths.push(target)
    }
    fn rejected(&mut self, target: usize, _error: &Error) {
        self.rejected.push(target)
    }
}

#[tokio::test]
async fn the_observer_sees_each_validated_path_once_across_passes() {
    // Under `Exhausted` nothing a path concludes settles the target, so the run keeps going after
    // the path through the fetched intermediate validates, fetching the URIs that path points to
    // (which serve nothing) before it stops.
    let cps = settings();
    let mut pe = environment_with(CertSource::new());
    let mut fetcher = serving_the_intermediate();
    let mut seen = Seen::default();

    let summary = BuildAndValidate::new(cps, StopAt::Exhausted)
        .run(
            &mut pe,
            &[target()],
            &mut NoStapler,
            &mut seen,
            &mut fetcher,
        )
        .await;

    assert!(summary.attempts >= 2, "{summary:?}");
    assert_eq!(seen.paths, vec![(0, 0, 1, true)]);
    // The first pass, before the intermediate was fetched, found nothing.
    assert_eq!(seen.no_paths, vec![0]);
    // Nothing settles a target under `Exhausted`.
    assert_ne!(summary.stop, DynamicBuildStop::Definitive);
    // What was fetched stays in the registered source.
    assert_eq!(pe.certificate_source().unwrap().len(), 1);
}

#[tokio::test]
async fn without_a_fetcher_the_run_is_one_pass() {
    // The intermediate is one fetch away, and nothing goes to get it.
    let cps = settings();
    let mut pe = environment_with(CertSource::new());
    let mut seen = Seen::default();

    let summary = BuildAndValidate::new(cps, StopAt::FirstValid)
        .run(
            &mut pe,
            &[target()],
            &mut NoStapler,
            &mut seen,
            &mut NoFetcher,
        )
        .await;

    assert_eq!(summary.attempts, 1);
    assert_eq!(summary.certificates_added, 0);
    assert_eq!(seen.no_paths, vec![0]);
    assert!(seen.paths.is_empty());
    assert!(pe.certificate_source().unwrap().is_empty());
    assert_ne!(summary.stop, DynamicBuildStop::Definitive);
}

#[tokio::test]
async fn with_no_source_registered_nothing_is_fetched() {
    let cps = settings();
    let mut pe = environment();
    let mut fetcher = serving_the_intermediate();

    let summary = BuildAndValidate::new(cps, StopAt::FirstValid)
        .run(
            &mut pe,
            &[target()],
            &mut NoStapler,
            &mut NoObserver,
            &mut fetcher,
        )
        .await;

    assert_eq!(summary.stop, DynamicBuildStop::NoCertificateSource);
    assert!(fetcher.requested.is_empty());
}

#[tokio::test]
async fn an_added_source_is_built_from_on_the_first_pass() {
    // A source added with `add_certificate_source` rather than set: the first pass builds from it,
    // and the path it holds settles the target before any fetch is needed.
    let cps = settings();
    let mut pe = environment();
    pe.add_certificate_source(Box::new(pool_of(&environment(), &cps, CA)));
    let mut fetcher = serving_the_intermediate();

    let summary = BuildAndValidate::new(cps, StopAt::FirstValid)
        .run(
            &mut pe,
            &[target()],
            &mut NoStapler,
            &mut NoObserver,
            &mut fetcher,
        )
        .await;

    // Every target settled.
    assert_eq!(summary.stop, DynamicBuildStop::Definitive);
    assert!(fetcher.requested.is_empty());
}

#[tokio::test]
async fn a_set_source_alongside_an_added_one_is_not_fetched_into() {
    // Fetched certificates would go into the set source and build only with what it holds, and
    // later passes ask for paths by position in it, so the loop makes its first pass over both
    // sources and stops rather than fetch.
    let cps = settings();
    let mut pe = environment_with(CertSource::new());
    pe.add_certificate_source(Box::new(CertSource::new()));
    let mut fetcher = serving_the_intermediate();

    let summary = BuildAndValidate::new(cps, StopAt::FirstValid)
        .run(
            &mut pe,
            &[target()],
            &mut NoStapler,
            &mut NoObserver,
            &mut fetcher,
        )
        .await;

    assert_eq!(summary.attempts, 1);
    assert_eq!(summary.stop, DynamicBuildStop::MultipleCertificateSources);
    assert!(fetcher.requested.is_empty());
    // The set source is still set.
    assert!(pe.certificate_source().is_some());
}

#[tokio::test]
async fn the_two_runs_agree_without_fetching() {
    // Over the same source and targets, the asynchronous and synchronous runs validate the same paths
    // to the same conclusions: the guarantee that pittv3's std and no-std builds agree.
    let cps = settings();
    let targets = [target(), target()];
    let bav = BuildAndValidate::new(cps.clone(), StopAt::Exhausted);

    let mut pe = environment_with(pool_of(&environment(), &cps, CA));
    let mut by_run = Seen::default();
    bav.run(
        &mut pe,
        &targets,
        &mut NoStapler,
        &mut by_run,
        &mut NoFetcher,
    )
    .await;

    let mut by_local = Seen::default();
    bav.run_local(&pe, &targets, &mut NoStapler, &mut by_local);

    assert_eq!(by_run.paths.len(), 2, "{by_run:?}");
    assert_eq!(by_run, by_local);
}

/// Puts a marker in the target's CRL slot and counts the paths it was handed.
#[derive(Default)]
struct MarkingStapler {
    calls: usize,
}

const MARKER: &[u8] = b"stapled";

impl Stapler for MarkingStapler {
    fn staple(&mut self, path: &mut CertificationPath) {
        self.calls += 1;
        let last = path.crls.len() - 1;
        path.crls[last] = Some(MARKER.to_vec());
    }
}

/// Checks that each path it is shown carries the marker.
#[derive(Default)]
struct SeesMarker {
    paths: usize,
}

impl LocalBuildObserver for SeesMarker {
    fn path(&mut self, _pe: &PkiEnvironment, r: &PathRecord<'_>) {
        // The path the observer sees is the path that was validated.
        assert_eq!(r.path.crls.last().unwrap().as_deref(), Some(MARKER));
        self.paths += 1;
    }
}

#[test]
fn the_stapler_is_applied_before_validation() {
    let cps = settings();
    let pe = environment_with(pool_of(&environment(), &cps, CA));
    let mut stapler = MarkingStapler::default();
    let mut observer = SeesMarker::default();

    BuildAndValidate::new(cps, StopAt::FirstValid).run_local(
        &pe,
        &[target()],
        &mut stapler,
        &mut observer,
    );

    assert_eq!(observer.paths, 1);
    assert_eq!(stapler.calls, 1);
}

#[test]
fn rejected_and_no_paths_are_told_apart() {
    // Expired at the time of interest: building rejects the target itself.
    let mut expired = settings();
    expired.set_time_of_interest(TimeOfInterest::from_unix_secs(1700000000).unwrap());
    let pe = environment_with(pool_of(&environment(), &settings(), CA));
    let mut seen = Seen::default();
    BuildAndValidate::new(expired, StopAt::FirstValid).run_local(
        &pe,
        &[target()],
        &mut NoStapler,
        &mut seen,
    );
    assert_eq!(seen.rejected, vec![0]);
    assert!(seen.no_paths.is_empty());

    // Within its validity, but nothing to build with: no paths, and not settled, since a fetch
    // could still change that.
    let pe = environment();
    let mut seen = Seen::default();
    BuildAndValidate::new(settings(), StopAt::FirstValid).run_local(
        &pe,
        &[target()],
        &mut NoStapler,
        &mut seen,
    );
    assert_eq!(seen.no_paths, vec![0]);
    assert!(seen.rejected.is_empty());
}

#[test]
fn targets_are_identified_by_position() {
    // Two different targets, the end entity and the intermediate the anchor issued, each with a path
    // of its own: each path names the position of the target it was built for.
    let cps = settings();
    let pe = environment_with(pool_of(&environment(), &cps, CA));
    let mut seen = Seen::default();
    let other = PDVCertificate::try_from(CA).unwrap();

    BuildAndValidate::new(cps, StopAt::FirstValid).run_local(
        &pe,
        &[target(), other],
        &mut NoStapler,
        &mut seen,
    );

    assert_eq!(
        seen.paths.iter().map(|p| p.0).collect::<Vec<_>>(),
        vec![0, 1]
    );
}

#[test]
fn stapled_revocation_data_ignores_what_it_cannot_read() {
    let stapled = StapledRevocationData::new(
        &[b"not a crl".to_vec()],
        &[b"not ocsp".to_vec()],
        TimeOfInterest::default(),
    );
    assert!(stapled.is_empty());
}

// `build_and_validate` hands every path to the caller's stapler before validating it, as
// `the_stapler_is_applied_before_validation` shows for `run_local`. Revocation checking is off in
// these settings, so the marker is carried, not read.
#[tokio::test]
async fn build_and_validate_staples_each_path_it_validates() {
    let cps = settings();
    let mut pe = environment_with(CertSource::new());
    let mut fetcher = serving_the_intermediate();
    let mut stapler = MarkingStapler::default();

    let found = build_and_validate(
        &mut pe,
        &cps,
        &target(),
        StopAt::FirstValid,
        &mut stapler,
        &mut fetcher,
    )
    .await;

    assert!(found.is_valid());
    assert_eq!(found.tried.len(), stapler.calls);
    for tried in &found.tried {
        assert_eq!(tried.path.crls.last().unwrap().as_deref(), Some(MARKER));
    }
}

// `build_and_validate_local` reaches the same verdict as `build_and_validate` over a pool that
// already holds the path, without a summary, since it makes one pass and fetches nothing.
#[tokio::test]
async fn the_local_shortcut_agrees_with_the_async_one() {
    let cps = settings();
    let pe = environment_with(pool_of(&environment(), &cps, CA));
    let local = build_and_validate_local(&pe, &cps, &target(), StopAt::FirstValid, &mut NoStapler);

    let mut pe_async = environment_with(pool_of(&environment(), &cps, CA));
    let by_async = build_and_validate(
        &mut pe_async,
        &cps,
        &target(),
        StopAt::FirstValid,
        &mut NoStapler,
        &mut NoFetcher,
    )
    .await;

    assert!(local.is_valid());
    assert_eq!(local.tried.len(), by_async.tried.len());
    assert_eq!(
        local.valid_path().unwrap().path.intermediates.len(),
        by_async.valid_path().unwrap().path.intermediates.len()
    );
    assert!(local.summary.is_none());
    assert!(by_async.summary.is_some());
    assert!(local.target_rejected.is_none() && local.no_paths.is_none());
}

// The local shortcut staples each path before validating it, and reports a target building
// rejects as the async one does.
#[test]
fn the_local_shortcut_staples_and_reports_a_rejected_target() {
    let cps = settings();
    let pe = environment_with(pool_of(&environment(), &cps, CA));
    let mut stapler = MarkingStapler::default();
    let found = build_and_validate_local(&pe, &cps, &target(), StopAt::FirstValid, &mut stapler);
    assert!(found.is_valid());
    assert_eq!(found.tried.len(), stapler.calls);
    for tried in &found.tried {
        assert_eq!(tried.path.crls.last().unwrap().as_deref(), Some(MARKER));
    }

    let mut expired = settings();
    expired.set_time_of_interest(TimeOfInterest::from_unix_secs(1700000000).unwrap());
    let found =
        build_and_validate_local(&pe, &expired, &target(), StopAt::FirstValid, &mut NoStapler);
    assert!(matches!(
        found.target_rejected,
        Some(Error::PathValidation(_))
    ));
    assert!(found.tried.is_empty() && found.no_paths.is_none());
}

// With no certificate source registered, the builder says why it found no path, and both
// shortcuts carry the reason in `no_paths`. With a source that simply holds nothing useful, there
// is no reason to carry: no path, and `no_paths` is `None`.
#[tokio::test]
async fn no_paths_carries_the_builders_reason() {
    let cps = settings();

    let pe = environment();
    let local = build_and_validate_local(&pe, &cps, &target(), StopAt::FirstValid, &mut NoStapler);
    assert!(local.tried.is_empty() && local.target_rejected.is_none());
    assert!(local.no_paths.is_some(), "no reason given for no paths");

    let mut pe = environment();
    let by_async = build_and_validate(
        &mut pe,
        &cps,
        &target(),
        StopAt::FirstValid,
        &mut NoStapler,
        &mut NoFetcher,
    )
    .await;
    assert!(by_async.tried.is_empty());
    assert_eq!(by_async.no_paths, local.no_paths);

    let pe = environment_with(pool_of(&environment(), &cps, TA));
    let found = build_and_validate_local(&pe, &cps, &target(), StopAt::FirstValid, &mut NoStapler);
    assert!(found.tried.is_empty() && found.target_rejected.is_none());
    assert_eq!(found.no_paths, None);
}

// A pool that already holds the target's issuer, but not the link above it, has to chase the
// issuer's own URIs: the target's caIssuers URI serves only what the pool holds, so the fetch adds
// nothing. The chain is the certificateenroll.orc.com server certificate's under the FPKI,
// collected 2026-12-22 (see `examples/eca_orphan_issuer/README.md`): Federal Common Policy CA G2
// -> Federal Bridge CA G4 -> DoD Interoperability Root CA 2 -> ECA Root CA 5 -> WidePoint ECA 9
// -> the server certificate. The stub serves each certificate at the caIssuers URI that names it.

const ECA_DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/examples/eca_orphan_issuer"
);
const ECA9_URI: &str = "http://crl-server.orc.com/caCerts/WIDEPOINTECA9.p7c";
const ECA_ROOT_5_URI: &str = "http://crl.disa.mil/issuedto/ECAROOTCA5_IT.p7c";
const IRCA_2_URI: &str = "http://crl.disa.mil/issuedto/DODINTEROPERABILITYROOTCA2_IT.p7c";
const FBCA_G4_URI: &str = "http://repo.fpki.gov/bridge/caCertsIssuedTofbcag4.p7c";

fn eca_read(name: &str) -> Vec<u8> {
    std::fs::read(format!("{ECA_DIR}/{name}")).unwrap()
}

/// Inside every certificate's validity: the server certificate's starts 2026-08-27 and ECA Root
/// CA 5's ends 2027-05-08.
fn eca_settings() -> CertificationPathSettings {
    let mut cps = CertificationPathSettings::new();
    cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1_796_083_200).unwrap()); // 2026-12-01
    cps.set_check_revocation_status(false);
    cps
}

/// Federal Common Policy CA G2 as the only anchor, and a pool holding `names` and nothing else.
fn eca_environment(cps: &CertificationPathSettings, names: &[&str]) -> PkiEnvironment {
    let mut pe = PkiEnvironment::new();
    pe.populate_5280_pki_environment();
    let mut ta_source = TaSource::new();
    ta_source.push(CertFile {
        filename: "0-ta.der".to_string(),
        bytes: eca_read("0-ta.der"),
    });
    ta_source.initialize().unwrap();
    pe.add_trust_anchor_source(Box::new(ta_source));

    let mut cert_source = CertSource::new();
    for name in names {
        cert_source.push(CertFile {
            filename: name.to_string(),
            bytes: eca_read(name),
        });
    }
    cert_source.initialize(cps).unwrap();
    cert_source.find_all_partial_paths(&pe, cps);
    pe.set_certificate_source(cert_source);
    pe
}

fn eca_target() -> PDVCertificate {
    let mut ee = PDVCertificate::try_from(eca_read("5-target.der").as_slice()).unwrap();
    ee.parse_extensions(EXTS_OF_INTEREST);
    ee
}

fn serving_the_eca_chain() -> StubFetcher {
    StubFetcher {
        responses: BTreeMap::from([
            (ECA9_URI.to_string(), eca_read("4.der")),
            (ECA_ROOT_5_URI.to_string(), eca_read("3.der")),
            (IRCA_2_URI.to_string(), eca_read("2.der")),
            (FBCA_G4_URI.to_string(), eca_read("1.der")),
        ]),
        ..Default::default()
    }
}

/// Every URI in `requested` is asked for once.
fn assert_no_uri_fetched_twice(requested: &[String]) {
    let mut seen = requested.to_vec();
    seen.sort();
    seen.dedup();
    assert_eq!(
        seen.len(),
        requested.len(),
        "a URI was fetched twice: {requested:?}"
    );
}

#[tokio::test]
async fn a_pooled_issuer_without_the_link_above_it_is_chased() {
    // The pool holds WidePoint ECA 9 alone. The first pass finds no path, and its fetch has to
    // include ECA 9's caIssuers URI alongside the target's, which serves ECA 9 again.
    let cps = eca_settings();
    let mut pe = eca_environment(&cps, &["4.der"]);
    let mut fetcher = serving_the_eca_chain();

    let found = build_and_validate(
        &mut pe,
        &cps,
        &eca_target(),
        StopAt::FirstValid,
        &mut NoStapler,
        &mut fetcher,
    )
    .await;

    assert!(
        found.is_valid(),
        "expected a valid path, stopped with {:?}",
        found.summary.map(|s| s.stop)
    );
    assert_eq!(found.valid_path().unwrap().path.intermediates.len(), 4);
    assert_eq!(
        fetcher.requested[..2],
        [ECA9_URI.to_string(), ECA_ROOT_5_URI.to_string()]
    );
    assert_no_uri_fetched_twice(&fetcher.requested);
    let summary = found.summary.unwrap();
    assert_eq!(summary.certificates_added, 3);
    assert_eq!(summary.stop, DynamicBuildStop::Definitive);
}

#[tokio::test]
async fn the_chase_climbs_past_the_first_pooled_issuer() {
    // The pool holds WidePoint ECA 9 and ECA Root CA 5, but not the DoD Interoperability Root CA
    // 2 certificate above them. Chasing only the target's issuer would fetch ECA Root CA 5 again
    // and stop; its own caIssuers URI is the one that leads anywhere.
    let cps = eca_settings();
    let mut pe = eca_environment(&cps, &["4.der", "3.der"]);
    let mut fetcher = serving_the_eca_chain();

    let found = build_and_validate(
        &mut pe,
        &cps,
        &eca_target(),
        StopAt::FirstValid,
        &mut NoStapler,
        &mut fetcher,
    )
    .await;

    assert!(
        found.is_valid(),
        "expected a valid path, stopped with {:?}",
        found.summary.map(|s| s.stop)
    );
    assert!(fetcher.requested.contains(&IRCA_2_URI.to_string()));
    assert_no_uri_fetched_twice(&fetcher.requested);
    assert_eq!(found.summary.unwrap().certificates_added, 2);
}

#[tokio::test]
async fn a_missing_grandparent_is_fetched_and_joins_the_pooled_chain_above_it() {
    // The pool holds WidePoint ECA 9 and the chain above ECA Root CA 5 (DoD Interoperability Root
    // CA 2 and Federal Bridge CA G4), but not ECA Root CA 5 itself. ECA 9's caIssuers URI serves it,
    // and once added it joins the partial path IRCA 2 already has to the anchor: one fetch, one
    // certificate, and nothing above it fetched again.
    let cps = eca_settings();
    let mut pe = eca_environment(&cps, &["4.der", "2.der", "1.der"]);
    let mut fetcher = serving_the_eca_chain();

    let found = build_and_validate(
        &mut pe,
        &cps,
        &eca_target(),
        StopAt::FirstValid,
        &mut NoStapler,
        &mut fetcher,
    )
    .await;

    assert!(
        found.is_valid(),
        "expected a valid path, stopped with {:?}",
        found.summary.map(|s| s.stop)
    );
    assert_eq!(found.valid_path().unwrap().path.intermediates.len(), 4);
    assert_eq!(
        fetcher.requested,
        [ECA9_URI.to_string(), ECA_ROOT_5_URI.to_string()]
    );
    let summary = found.summary.unwrap();
    assert_eq!(summary.attempts, 2);
    assert_eq!(summary.certificates_added, 1);
}
