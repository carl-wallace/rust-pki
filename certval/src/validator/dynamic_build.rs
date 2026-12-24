//! What [`BuildAndValidate`]'s `run` uses between passes, and a shortcut for one target.
//!
//! A [`CertificateFetcher`] fetches the certificates that AIA and SIA URIs name. How certificates
//! are fetched is the fetcher's, so a caller can count, mirror or stub the fetches; [`NoFetcher`]
//! fetches nothing, and `HttpCertificateFetcher` (`remote`) is the one that goes to the network.
//! [`DynamicBuildSummary`] and [`DynamicBuildStop`] say what the building loop did and why it
//! stopped.
//!
//! [`build_and_validate()`] is a run for one target with the observer already supplied, for callers
//! that want the outcome for one certificate and nothing else; [`build_and_validate_local()`] is the
//! same over [`run_local`](BuildAndValidate::run_local), synchronous and fetching nothing.

use alloc::{string::String, vec::Vec};

use crate::*;

/// Fetches the certificates that AIA and SIA URIs name, for a [`BuildAndValidate`] run between its
/// passes.
///
/// An implementation appends what it fetched to `cert_source` and leaves parsing it to the loop.
/// Appending rather than returning is what lets an implementation wrap another one and see what the
/// inner one added by comparing [`len`](CertVector::len) before and after, which is how a caller
/// mirrors fetched certificates into a store of its own without the loop knowing that store exists.
///
/// The run is generic over its fetcher rather than taking a trait object, so `fetch` can be an
/// `async fn`. The run's future is `Send` exactly when the fetcher's is; this trait does not
/// promise it on an implementation's behalf. [`NoFetcher`] fetches nothing.
#[allow(async_fn_in_trait)]
pub trait CertificateFetcher {
    /// Fetches the certificates `uris` name and appends them to `cert_source`.
    ///
    /// `uris` holds only URIs not passed to an earlier call in the same run. An error ends the run;
    /// a URI that simply yields nothing is not an error.
    async fn fetch(
        &mut self,
        pe: &PkiEnvironment,
        uris: &[String],
        cert_source: &mut CertSource,
    ) -> Result<()>;
}

/// Fetches nothing, so a [`BuildAndValidate`] run makes one pass over its targets.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoFetcher;

impl CertificateFetcher for NoFetcher {
    async fn fetch(
        &mut self,
        _pe: &PkiEnvironment,
        _uris: &[String],
        _cert_source: &mut CertSource,
    ) -> Result<()> {
        Ok(())
    }
}

/// Why a [`BuildAndValidate`] run stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DynamicBuildStop {
    /// Every target was settled.
    Definitive,
    /// Every URI collected so far had already been fetched.
    NoNewUris,
    /// A fetch added no certificate to the pool, so no new path could exist.
    NothingAdded,
    /// The fetcher returned this error.
    FetchFailed(Error),
    /// [`CertSource::initialize`] returned this error after a fetch, so the pool's state is unknown:
    /// its parsed certificates may no longer line up with its buffers, or its indexes may not have
    /// been rebuilt. Do not validate against the pool or save it. Not known to happen:
    /// `initialize` records a certificate it cannot use rather than failing on it.
    PoolInvalid(Error),
    /// No certificate source was set with
    /// [`PkiEnvironment::set_certificate_source`], so there was nothing to add fetched certificates
    /// to. The first pass was made; nothing was fetched.
    NoCertificateSource,
    /// Sources were added with [`PkiEnvironment::add_certificate_source`] alongside the one set with
    /// [`PkiEnvironment::set_certificate_source`]. Fetched certificates go into the set source and
    /// build only with its certificates, and later passes ask for paths by position in that source,
    /// so dynamic building needs it to be the only source: merge the others into it. The first pass
    /// was made, over every source; nothing was fetched.
    MultipleCertificateSources,
    /// The path length limit was reached: as many fetches as a path of
    /// [`PS_MAX_PATH_LENGTH_CONSTRAINT`] certificates could need, one per intermediate, so a further
    /// fetch could only add certificates that no acceptable path has room for.
    PathLengthLimit,
    /// The run's fetches had added [`PS_MAX_AIA_SIA_CERTS`] certificates to the pool, so no further
    /// fetch was made. This bounds a responder that answers every fetch with certificates naming
    /// URIs not yet fetched. Only what the run fetched counts, not what the pool held when the run
    /// began, and the count is checked before each fetch, so the last fetch can take it past the
    /// limit.
    FetchLimit,
}

/// What the building loop of a [`BuildAndValidate`] run did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DynamicBuildSummary {
    /// How many passes were made over the targets. The first precedes any fetch.
    pub attempts: usize,
    /// How many URIs were passed to the fetcher, across every fetch.
    pub uris_requested: usize,
    /// How many certificates the fetches added to the registered certificate source.
    pub certificates_added: usize,
    /// Why the loop stopped.
    pub stop: DynamicBuildStop,
}

/// One certification path [`build_and_validate()`] tried.
#[derive(Clone)]
pub struct TriedPath {
    /// The path, as validated.
    pub path: CertificationPath,
    /// The results validation left.
    pub results: CertificationPathResults,
    /// `Ok` when the path validated (revocation included, when the settings ask for it), otherwise
    /// why it did not.
    pub outcome: Result<()>,
}

/// What [`build_and_validate()`] or [`build_and_validate_local()`] found for its target.
#[derive(Clone)]
pub struct BuildOutcome {
    /// Every path tried, in the order tried, each once however many passes found it. Under
    /// [`StopAt::FirstValid`] building stops at the first path that validates, so a valid path, when
    /// there is one, is the last entry; under [`StopAt::Exhausted`] there may be several.
    pub tried: Vec<TriedPath>,
    /// Set when building rejected the target itself, for instance because it is not valid at the
    /// time of interest. No path is tried in that case.
    pub target_rejected: Option<Error>,
    /// Why the builder found no path for the target, when it gave a reason rather than an empty
    /// list: for instance, no certificate source registered. Taken from the last pass that found
    /// none, so with `tried` empty and this `None`, the builder simply found no path.
    pub no_paths: Option<Error>,
    /// What the building loop did: `None` from [`build_and_validate_local()`], which makes one
    /// pass and fetches nothing.
    pub summary: Option<DynamicBuildSummary>,
}

impl BuildOutcome {
    /// Whether a path to the target validated. This is the verdict; the rest says how it was reached.
    pub fn is_valid(&self) -> bool {
        self.tried.iter().any(|t| t.outcome.is_ok())
    }

    /// The first path that validated, if one did.
    pub fn valid_path(&self) -> Option<&TriedPath> {
        self.tried.iter().find(|t| t.outcome.is_ok())
    }
}

/// Builds and validates paths for `target`, fetching what the paths need as it goes, until the target
/// is settled as `stop` says, building rejects it, or the building loop runs out of things to fetch.
///
/// A [`BuildAndValidate`] run over the one target that keeps every path. Set and prepare the
/// certificate source on `pe` first, as [`BuildAndValidate`]'s `run` describes; an empty
/// [`CertSource::new`] is fine when every intermediate is to be fetched. It stays set afterwards,
/// holding everything fetched.
///
/// `stapler` puts revocation data the caller holds into each path before it is validated, for
/// instance the CRLs and OCSP responses that arrived with a signed message
/// ([`StapledRevocationData`]); pass [`NoStapler`] when there is none.
pub async fn build_and_validate<S: Stapler, F: CertificateFetcher>(
    pe: &mut PkiEnvironment,
    cps: &CertificationPathSettings,
    target: &PDVCertificate,
    stop: StopAt,
    stapler: &mut S,
    fetcher: &mut F,
) -> BuildOutcome {
    let mut observer = BuildAndValidateObserver::default();
    let summary = BuildAndValidate::new(cps.clone(), stop)
        .run(
            pe,
            core::slice::from_ref(target),
            stapler,
            &mut observer,
            fetcher,
        )
        .await;

    observer.into_outcome(Some(summary))
}

/// Builds and validates paths for `target` as [`build_and_validate()`] does, in one pass over the
/// certificate sources registered on `pe`, fetching nothing and checking revocation with
/// `check_revocation_local`: what is stapled, cached or held by a registered CRL source.
///
/// A [`BuildAndValidate::run_local`] over the one target that keeps every path. Synchronous, takes
/// the environment shared, and is available in every build, including one without `std`. The
/// outcome's `summary` is `None`.
pub fn build_and_validate_local<S: Stapler>(
    pe: &PkiEnvironment,
    cps: &CertificationPathSettings,
    target: &PDVCertificate,
    stop: StopAt,
    stapler: &mut S,
) -> BuildOutcome {
    let mut observer = BuildAndValidateObserver::default();
    BuildAndValidate::new(cps.clone(), stop).run_local(
        pe,
        core::slice::from_ref(target),
        stapler,
        &mut observer,
    );
    observer.into_outcome(None)
}

/// The observer behind [`build_and_validate()`] and [`build_and_validate_local()`]: keeps every path
/// tried, why building rejected the target if it did, and why it found no path if it said.
#[derive(Default)]
struct BuildAndValidateObserver {
    tried: Vec<TriedPath>,
    target_rejected: Option<Error>,
    no_paths: Option<Error>,
}

impl BuildAndValidateObserver {
    fn record_path(&mut self, record: &PathRecord<'_>) {
        self.tried.push(TriedPath {
            path: record.path.clone(),
            results: record.results.clone(),
            outcome: *record.outcome,
        });
    }

    fn into_outcome(self, summary: Option<DynamicBuildSummary>) -> BuildOutcome {
        BuildOutcome {
            tried: self.tried,
            target_rejected: self.target_rejected,
            no_paths: self.no_paths,
            summary,
        }
    }
}

impl BuildObserver for BuildAndValidateObserver {
    async fn path(&mut self, _pe: &PkiEnvironment, record: &PathRecord<'_>) {
        self.record_path(record);
    }

    fn no_paths(&mut self, _pe: &PkiEnvironment, _target: usize, error: Option<&Error>) {
        self.no_paths = error.copied();
    }

    fn rejected(&mut self, _target: usize, error: &Error) {
        self.target_rejected = Some(*error);
    }
}

impl LocalBuildObserver for BuildAndValidateObserver {
    fn path(&mut self, _pe: &PkiEnvironment, record: &PathRecord<'_>) {
        self.record_path(record);
    }

    fn no_paths(&mut self, _pe: &PkiEnvironment, _target: usize, error: Option<&Error>) {
        self.no_paths = error.copied();
    }

    fn rejected(&mut self, _target: usize, error: &Error) {
        self.target_rejected = Some(*error);
    }
}

// The loop's stopping rules and the per-target attempt. The attempt is crate-private, so its tests
// live here rather than in `tests/dynamic_build.rs`, which drives runs through the public API.
#[cfg(all(test, feature = "std", feature = "rsa"))]
mod tests {
    use std::collections::BTreeMap;

    use crate::*;

    const CA_ISSUERS_URI: &str = "http://cacerts.digicert.com/DigiCertGlobalCAG2.crt";
    const TA: &[u8] = include_bytes!("../../tests/examples/amazon.com/0-ta.der");
    const CA: &[u8] = include_bytes!("../../tests/examples/amazon.com/1.der");
    const EE: &[u8] = include_bytes!("../../tests/examples/amazon.com/2-target.der");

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

    /// Answers each URI with the next of the `tests/examples/aia_chain` certificates, each of which
    /// names the one after it in its caIssuers extension, so every fetch adds a certificate and
    /// hands the loop a URI it has not fetched.
    struct ServesTheChain {
        certs: Vec<Vec<u8>>,
    }

    impl ServesTheChain {
        fn new() -> Self {
            let mut certs: Vec<_> = (0..14)
                .map(|n| std::fs::read(format!("tests/examples/aia_chain/{n:02}.der")).unwrap())
                .collect();
            certs.reverse();
            ServesTheChain { certs }
        }
    }

    impl CertificateFetcher for ServesTheChain {
        async fn fetch(
            &mut self,
            _pe: &PkiEnvironment,
            uris: &[String],
            cert_source: &mut CertSource,
        ) -> Result<()> {
            for uri in uris {
                cert_source.push(CertFile {
                    filename: uri.clone(),
                    bytes: self.certs.pop().unwrap(),
                });
            }
            Ok(())
        }
    }

    /// Records what a run reported about each target on each pass.
    #[derive(Default)]
    struct Heard {
        /// `(target, found, repeats, validated)` for each pass that found paths.
        found: Vec<(usize, usize, usize, usize)>,
        /// `(target, the builder's error)` for each pass that found none.
        no_paths: Vec<(usize, Option<Error>)>,
        /// The target, for each pass on which building rejected it.
        rejected: Vec<usize>,
    }

    impl Heard {
        fn paths_found(&mut self, target: usize, found: usize, repeats: usize, validated: usize) {
            self.found.push((target, found, repeats, validated));
        }
        fn no_paths(&mut self, target: usize, error: Option<&Error>) {
            self.no_paths.push((target, error.copied()));
        }
        fn rejected(&mut self, target: usize) {
            self.rejected.push(target);
        }
    }

    impl BuildObserver for Heard {
        fn paths_found(&mut self, target: usize, found: usize, repeats: usize, validated: usize) {
            Heard::paths_found(self, target, found, repeats, validated);
        }
        fn no_paths(&mut self, _pe: &PkiEnvironment, target: usize, error: Option<&Error>) {
            Heard::no_paths(self, target, error);
        }
        fn rejected(&mut self, target: usize, _error: &Error) {
            Heard::rejected(self, target);
        }
    }

    impl LocalBuildObserver for Heard {
        fn paths_found(&mut self, target: usize, found: usize, repeats: usize, validated: usize) {
            Heard::paths_found(self, target, found, repeats, validated);
        }
        fn no_paths(&mut self, _pe: &PkiEnvironment, target: usize, error: Option<&Error>) {
            Heard::no_paths(self, target, error);
        }
        fn rejected(&mut self, target: usize, _error: &Error) {
            Heard::rejected(self, target);
        }
    }

    /// One `process_local` over `target()` with `state`, as a pass of `run_local` makes it, telling
    /// `heard` and collecting into `uris`.
    fn process_once(
        bav: &BuildAndValidate,
        pe: &PkiEnvironment,
        state: &mut TargetState,
        heard: &mut Heard,
        uris: &mut Vec<String>,
    ) {
        let targets = [target()];
        let mut work = BuildAndValidateState {
            targets: &targets,
            states: vec![core::mem::take(state)],
            stapler: &mut NoStapler,
            observer: heard,
        };
        bav.process_local(pe, &mut work, uris);
        *state = work.states.pop().unwrap();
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

    /// An environment with `cert_source` set, for processing a target directly.
    fn environment_with(cert_source: CertSource) -> PkiEnvironment {
        let mut pe = environment();
        pe.set_certificate_source(cert_source);
        pe
    }

    #[test]
    fn a_rejected_target_collects_no_uris() {
        // A time of interest after the end entity expired: the builder rejects it, and its caIssuers
        // URI, which no fetch could make useful, is not collected.
        let mut cps = settings();
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1700000000).unwrap());
        let pe = environment_with(pool_of(&environment(), &cps, CA));
        let bav = BuildAndValidate::new(cps, StopAt::FirstValid);
        let mut state = TargetState::new();
        let mut heard = Heard::default();
        let mut uris = vec![];

        process_once(&bav, &pe, &mut state, &mut heard, &mut uris);

        assert_eq!(heard.rejected, vec![0]);
        assert!(state.is_settled());
        assert!(uris.is_empty());
    }
    #[tokio::test]
    async fn stops_when_no_uri_is_left_to_fetch() {
        // A target with no AIA or SIA extension and nothing to build with: the first pass finds no
        // path and collects no URI, so the loop has nothing to fetch.
        let cps = settings();
        let mut pe = environment_with(CertSource::new());
        let mut fetcher = serving_the_intermediate();
        let mut no_aia = PDVCertificate::try_from(
            include_bytes!(
                "../../tests/examples/PKITS_data_2048/certs/ValidCertificatePathTest1EE.crt"
            )
            .as_slice(),
        )
        .unwrap();
        no_aia.parse_extensions(EXTS_OF_INTEREST);

        let summary = BuildAndValidate::new(cps, StopAt::FirstValid)
            .run(
                &mut pe,
                &[no_aia],
                &mut NoStapler,
                &mut NoObserver,
                &mut fetcher,
            )
            .await;

        assert_eq!(summary.stop, DynamicBuildStop::NoNewUris);
        assert_eq!(summary.attempts, 1);
        assert!(fetcher.requested.is_empty());
    }

    #[tokio::test]
    async fn finds_only_new_paths_after_a_fetch() {
        // The pool starts with the intermediate, so the first pass validates the path through it;
        // under `Exhausted` the target stays unsettled and its caIssuers URI is fetched. That serves
        // an unrelated CA, so the second pass asks only for paths through what the fetch added and
        // finds none. Were the threshold left at zero, the second pass would find the first path
        // again, as a repeat.
        let cps = settings();
        let mut pe = environment_with(pool_of(&environment(), &cps, CA));
        let mut fetcher = StubFetcher {
            responses: BTreeMap::from([(
                CA_ISSUERS_URI.to_string(),
                include_bytes!("../../tests/examples/PKITS_data_2048/certs/GoodCACert.crt")
                    .to_vec(),
            )]),
            ..Default::default()
        };
        let mut seen = Heard::default();

        let summary = BuildAndValidate::new(cps, StopAt::Exhausted)
            .run(
                &mut pe,
                &[target()],
                &mut NoStapler,
                &mut seen,
                &mut fetcher,
            )
            .await;

        assert_eq!(seen.found, vec![(0, 1, 0, 1)]);
        assert_eq!(seen.no_paths, vec![(0, None)]);
        assert_eq!(summary.certificates_added, 1);
        assert_eq!(summary.attempts, 2);
        assert_eq!(summary.stop, DynamicBuildStop::NoNewUris);
        assert!(fetcher.requested.contains(&CA_ISSUERS_URI.to_string()));
    }

    #[tokio::test]
    async fn stops_at_the_path_length_limit() {
        // Every fetch adds a certificate naming a URI not fetched before, and the target never
        // settles, so only the pass cap ends the loop: one pass before any fetch, then one per
        // fetch the limit allows.
        let cps = settings();
        let mut pe = environment_with(CertSource::new());
        let mut fetcher = ServesTheChain::new();

        let summary = BuildAndValidate::new(cps, StopAt::FirstValid)
            .run(
                &mut pe,
                &[target()],
                &mut NoStapler,
                &mut NoObserver,
                &mut fetcher,
            )
            .await;

        let fetches = usize::from(PS_MAX_PATH_LENGTH_CONSTRAINT - 2);
        assert_eq!(summary.stop, DynamicBuildStop::PathLengthLimit);
        assert_eq!(summary.attempts, fetches + 1);
        assert_eq!(summary.certificates_added, fetches);
    }

    #[tokio::test]
    async fn a_fetcher_that_shrinks_the_pool_adds_nothing() {
        // `CertificateFetcher` gets `&mut CertSource`, so a fetcher can replace the pool with a
        // smaller one. That is counted as nothing added, ending the run, rather than underflowing.
        struct EmptiesThePool;
        impl CertificateFetcher for EmptiesThePool {
            async fn fetch(
                &mut self,
                _pe: &PkiEnvironment,
                _uris: &[String],
                cert_source: &mut CertSource,
            ) -> Result<()> {
                *cert_source = CertSource::new();
                Ok(())
            }
        }

        // Under `Exhausted` the target stays unsettled after the first pass, so its caIssuers URI
        // is fetched.
        let cps = settings();
        let mut pe = environment_with(pool_of(&environment(), &cps, CA));

        let summary = BuildAndValidate::new(cps, StopAt::Exhausted)
            .run(
                &mut pe,
                &[target()],
                &mut NoStapler,
                &mut NoObserver,
                &mut EmptiesThePool,
            )
            .await;

        assert_eq!(summary.certificates_added, 0);
        assert_eq!(summary.stop, DynamicBuildStop::NothingAdded);
        assert_eq!(summary.attempts, 1);
    }

    #[test]
    fn first_valid_settles_on_a_valid_path() {
        let cps = settings();
        let pe = environment_with(pool_of(&environment(), &cps, CA));
        let bav = BuildAndValidate::new(cps, StopAt::FirstValid);
        let mut state = TargetState::new();
        let mut heard = Heard::default();
        let mut uris = vec![];

        process_once(&bav, &pe, &mut state, &mut heard, &mut uris);

        assert_eq!(heard.found, vec![(0, 1, 0, 1)]);
        assert!(state.is_settled());
        // The target's own URI is collected on every pass, before anything is tried.
        assert_eq!(uris, vec![CA_ISSUERS_URI.to_string()]);

        // A settled target is not tried again, and nothing is reported for it.
        process_once(&bav, &pe, &mut state, &mut heard, &mut uris);
        assert_eq!(heard.found.len(), 1);
        assert!(heard.no_paths.is_empty());
    }
    #[test]
    fn a_revoked_end_entity_settles_only_under_first_valid() {
        let revoked = Err(Error::PathValidation(
            PathValidationStatus::CertificateRevokedEndEntity,
        ));

        let mut first_valid = TargetState::new();
        assert!(first_valid.settle(StopAt::FirstValid, &revoked));
        assert!(first_valid.is_settled());

        let mut exhausted = TargetState::new();
        assert!(!exhausted.settle(StopAt::Exhausted, &revoked));
        assert!(!exhausted.is_settled());
    }

    #[test]
    fn a_path_found_again_is_not_validated_again() {
        // Under `Exhausted` the target does not settle, so the next pass finds the same path and
        // skips it as a repeat.
        let cps = settings();
        let pe = environment_with(pool_of(&environment(), &cps, CA));
        let bav = BuildAndValidate::new(cps, StopAt::Exhausted);
        let mut state = TargetState::new();
        let mut heard = Heard::default();

        process_once(&bav, &pe, &mut state, &mut heard, &mut vec![]);
        process_once(&bav, &pe, &mut state, &mut heard, &mut vec![]);

        assert_eq!(heard.found, vec![(0, 1, 0, 1), (0, 1, 1, 0)]);
        assert_eq!(state.paths_tried(), 1);
        assert!(!state.is_settled());
    }
    #[test]
    fn no_paths_collects_the_targets_uris() {
        let bav = BuildAndValidate::new(settings(), StopAt::FirstValid);
        let pe = environment();
        let mut state = TargetState::new();
        let mut heard = Heard::default();
        let mut uris = vec![];

        process_once(&bav, &pe, &mut state, &mut heard, &mut uris);

        // No certificate source is set, so the builder reports that rather than an empty list.
        assert_eq!(heard.no_paths, vec![(0, Some(Error::Unrecognized))]);
        assert!(!state.is_settled());
        assert_eq!(uris, vec![CA_ISSUERS_URI.to_string()]);
    }
}
