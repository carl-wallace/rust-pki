//! Building and validating paths for a set of targets, with certval doing all of it and the caller
//! watching.
//!
//! [`BuildAndValidate`] owns every step between "here are the targets" and "here is what each path
//! concluded": finding each target's paths, skipping a path already tried, stapling, validating
//! (trust anchor constraints, [`validate_path`](crate::PkiEnvironment::validate_path), revocation),
//! deciding when a target is settled, and, with a fetcher, chasing AIA and SIA URIs between passes.
//!
//! The caller takes part through three traits, each with a type that does nothing:
//!
//! - a [`Stapler`] ([`NoStapler`](crate::NoStapler)) may put revocation data into a path before it is validated, the
//!   only change anyone outside the run makes to a path;
//! - an observer, [`BuildObserver`] for the asynchronous run and [`LocalBuildObserver`] for
//!   [`run_local`](BuildAndValidate::run_local) ([`NoObserver`] is both), is told what happened and
//!   can only read it, so it cannot change a verdict or when a target is settled;
//! - a [`CertificateFetcher`] ([`NoFetcher`](crate::NoFetcher)), for [`run`](BuildAndValidate::run)
//!   only, fetches between passes.
//!
//! The caller sets the certificate source to build from on the [`PkiEnvironment`] with
//! [`set_certificate_source`](PkiEnvironment::set_certificate_source) before running, having merged
//! whatever stores it has into it, and the source stays set throughout, so the observer sees the
//! environment the paths were built from. A fetching run adds what it fetches to that source, which
//! is why it takes the environment mutably.
//!
//! Targets are identified by their position in the slice the run is given.
//!
//! | Run | Fetching | Revocation | Builds without `std` |
//! |---|---|---|---|
//! | [`run`](BuildAndValidate::run) | with a fetcher other than `NoFetcher` | `check_revocation`; `check_revocation_local` without `std` | yes |
//! | [`run_local`](BuildAndValidate::run_local) | never | `check_revocation_local` | yes |
//!
//! Over the same source with nothing fetched, the two validate the same paths and differ only in
//! that revocation checking for `run_local` uses nothing it would have to go and get.
//!
//! The loop in `run` was pittv3's `--dynamic-build` loop, moved here so that every consumer gets the
//! same stopping rules instead of a copy that drifts: pittv3's copy refetched one URI per pass for a
//! long time before anyone noticed. `build_graph` (`std`) is the other dynamic traversal in the
//! crate. It chases every URI to exhaustion to prepare a store ahead of time, where this loop chases
//! only what a target needs and stops as soon as the target is settled.

use alloc::{string::String, vec, vec::Vec};

use log::{debug, error, info};

use crate::util::pdv_utilities::{collect_uris_from_path, collect_uris_from_prospective_issuers};
use crate::validator::target_attempt::PathDiscoveryAttempt;
use crate::{
    collect_uris_from_aia_and_sia, collect_uris_from_aia_and_sia_for_graph_build,
    validate_one_path_local, CertSource, CertVector, CertificateFetcher, CertificationPath,
    CertificationPathResults, CertificationPathSettings, DynamicBuildStop, DynamicBuildSummary,
    Error, PDVCertificate, PkiEnvironment, Result, Stapler, StopAt, TargetState,
    PS_MAX_PATH_LENGTH_CONSTRAINT,
};

use core::time::Duration;

/// The certificate source, taken off the environment for one fetch, and put back when this is
/// dropped.
///
/// A fetcher takes the environment shared and the source mutably, and the source is a field of the
/// environment, so the two can only be lent at once with the source taken off. Putting it back in
/// `drop` keeps it registered however the fetch ends: completed, with the run's future dropped at
/// the fetch's `.await` (a timeout or `select!` around `run`), or with the fetcher panicking.
struct TakenSource<'a> {
    pe: &'a mut PkiEnvironment,
    pool: CertSource,
}

impl<'a> TakenSource<'a> {
    /// Takes the certificate source off `pe`, or returns `None` when none is set.
    fn take(pe: &'a mut PkiEnvironment) -> Option<Self> {
        let pool = pe.take_certificate_source()?;
        Some(Self { pe, pool })
    }

    /// The environment, shared, and the source, mutably: what a fetch and a partial-path search take.
    fn parts(&mut self) -> (&PkiEnvironment, &mut CertSource) {
        (&*self.pe, &mut self.pool)
    }
}

impl Drop for TakenSource<'_> {
    fn drop(&mut self) {
        self.pe
            .set_certificate_source(core::mem::take(&mut self.pool));
    }
}

/// One path a [`BuildAndValidate`] run validated, and what validating it concluded.
pub struct PathRecord<'a> {
    /// Which of the run's targets the path is for: its position in the slice the run was given.
    pub target: usize,
    /// Which of the target's validated paths this is, counting from zero across every pass. A path
    /// is validated at most once per run, so this also counts distinct paths.
    pub index: usize,
    /// The path as validated, with anything the stapler added.
    pub path: &'a CertificationPath,
    /// The settings the path was judged under: the run's, with the trust anchor's constraints
    /// folded in.
    pub cps: &'a CertificationPathSettings,
    /// The results validation left.
    pub results: &'a CertificationPathResults,
    /// `Ok` when the path validated, revocation included when the settings ask for it; otherwise
    /// why not.
    pub outcome: &'a Result<()>,
    /// How long stapling, validating and checking revocation took. `None` from
    /// [`run_local`](BuildAndValidate::run_local), which builds without `std` and so without a
    /// clock.
    pub duration: Option<Duration>,
}

/// What the asynchronous run tells its caller. Every method does nothing unless implemented, so a
/// caller implements only what it records. `target` is the target's position in the slice the run
/// was given.
///
/// `path` is asynchronous, for a caller whose record of a path involves the network (pittv3 checks
/// the URIs a path's certificates carry); the rest are not.
#[allow(async_fn_in_trait)]
pub trait BuildObserver {
    /// A path was validated.
    async fn path(&mut self, _pe: &PkiEnvironment, _record: &PathRecord<'_>) {}

    /// The builder found `found` paths for the target on this pass. `repeats` of them had been
    /// tried on an earlier pass and were skipped; `validated` were validated, each reported to
    /// [`path`](Self::path) before this. `validated` is fewer than `found - repeats` when a path
    /// settled the target before the rest were reached.
    fn paths_found(&mut self, _target: usize, _found: usize, _repeats: usize, _validated: usize) {}

    /// The builder found no path for the target on this pass; a later pass may. `error` is the
    /// builder's, when it returned one rather than an empty list: for instance, no certificate
    /// source registered.
    fn no_paths(&mut self, _pe: &PkiEnvironment, _target: usize, _error: Option<&Error>) {}

    /// Building rejected the target itself, for instance because it is not valid at the time of
    /// interest. No fetch can change that, so the target is settled and no path is tried.
    fn rejected(&mut self, _target: usize, _error: &Error) {}
}

/// What [`run_local`](BuildAndValidate::run_local) tells its caller: [`BuildObserver`] with every
/// method synchronous, for a build without `std`, which has no executor to drive one that is not.
pub trait LocalBuildObserver {
    /// A path was validated.
    fn path(&mut self, _pe: &PkiEnvironment, _record: &PathRecord<'_>) {}

    /// As [`BuildObserver::paths_found`].
    fn paths_found(&mut self, _target: usize, _found: usize, _repeats: usize, _validated: usize) {}

    /// As [`BuildObserver::no_paths`].
    fn no_paths(&mut self, _pe: &PkiEnvironment, _target: usize, _error: Option<&Error>) {}

    /// As [`BuildObserver::rejected`].
    fn rejected(&mut self, _target: usize, _error: &Error) {}
}

/// Observes nothing, for a caller that wants only what a run's summary says.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoObserver;

impl BuildObserver for NoObserver {}
impl LocalBuildObserver for NoObserver {}

/// What a run works on from one pass to the next: its targets, what has been learned about each,
/// and the caller's stapler and observer. What paths are judged by stays with the
/// [`BuildAndValidate`] whose passes use it.
pub(crate) struct BuildAndValidateState<'a, S, O> {
    pub targets: &'a [PDVCertificate],
    /// One per target, in `targets` order.
    pub states: Vec<TargetState>,
    pub stapler: &'a mut S,
    pub observer: &'a mut O,
}

/// Builds and validates certification paths for a set of targets, telling an observer about each.
/// See the [module documentation](self) for how a caller takes part.
///
/// ```
/// # use certval::*;
/// # async fn example(
/// #     mut pe: PkiEnvironment,
/// #     cps: CertificationPathSettings,
/// #     merged_stores: CertSource,
/// #     targets: Vec<PDVCertificate>,
/// #     mut stapled: impl Stapler,
/// #     mut reporter: impl BuildObserver,
/// #     mut http: impl CertificateFetcher,
/// # ) -> DynamicBuildSummary {
/// pe.set_certificate_source(merged_stores);
/// let summary = BuildAndValidate::new(cps, StopAt::FirstValid)
///     .run(&mut pe, &targets, &mut stapled, &mut reporter, &mut http)
///     .await;
/// # summary
/// # }
/// ```
///
/// Holds what a run judges paths by: the settings and when a target is settled. What each path
/// concluded is told to the observer.
#[derive(Clone)]
pub struct BuildAndValidate {
    cps: CertificationPathSettings,
    stop: StopAt,
}

impl BuildAndValidate {
    /// Prepares to build and validate under `cps`, stopping on each target as `stop` says.
    pub fn new(cps: CertificationPathSettings, stop: StopAt) -> Self {
        BuildAndValidate { cps, stop }
    }

    /// The settings paths are judged under, before each trust anchor's constraints are folded in.
    pub fn settings(&self) -> &CertificationPathSettings {
        &self.cps
    }

    /// When a target is settled.
    pub fn stop_at(&self) -> StopAt {
        self.stop
    }

    /// Builds and validates paths for `targets` against the certificate sources registered on `pe`,
    /// checking revocation with `check_revocation`, and tells `observer` what happened.
    ///
    /// With [`NoFetcher`](crate::NoFetcher) this is one pass, over every source. With a fetcher that fetches, it is the
    /// building loop: after each pass it fetches the AIA and SIA URIs collected for targets not yet
    /// settled, adds what came back to the source set with
    /// [`PkiEnvironment::set_certificate_source`], and makes another pass, finding for each target
    /// only the paths through what was added. A path found on more than one pass is validated, and
    /// reported, once. The [`DynamicBuildSummary`] says what the loop did and why it stopped.
    ///
    /// The loop needs that source set and no other: with none set it stops after the first pass with
    /// [`DynamicBuildStop::NoCertificateSource`], and with sources also added through
    /// [`PkiEnvironment::add_certificate_source`] with [`DynamicBuildStop::MultipleCertificateSources`].
    /// Set the source first, with every intermediate the targets may need merged into it (see
    /// [`CertSource::merge`] and [`CertSource::merge_cbor`]), prepared with
    /// [`CertSource::initialize`] and, unless its partial paths came with it,
    /// [`CertSource::find_all_partial_paths`] ([`CertSource::expand_partial_paths`] after merging
    /// into a store that came with its paths). After each fetch the loop extends the partial paths
    /// with those through what was added, rather than finding them all again. The source stays
    /// registered afterwards, holding everything fetched, parsed and with its partial paths
    /// current, so it can be taken off with
    /// [`PkiEnvironment::take_certificate_source`] and serialized as a store, whichever way the run
    /// stopped except [`DynamicBuildStop::PoolInvalid`].
    pub async fn run(
        &self,
        pe: &mut PkiEnvironment,
        targets: &[PDVCertificate],
        stapler: &mut impl Stapler,
        observer: &mut impl BuildObserver,
        fetcher: &mut impl CertificateFetcher,
    ) -> DynamicBuildSummary {
        let mut state = BuildAndValidateState {
            targets,
            states: vec![TargetState::new(); targets.len()],
            stapler,
            observer,
        };

        // Each pass tries the targets and returns true once every one of them is settled. It is
        // given the threshold, zero on the first pass and after that the size of the source before
        // the pass's fetch, so only paths through what the fetch added come back; and the URI list,
        // to which the AIA and SIA URIs worth chasing are added.
        //
        // Between passes the loop fetches the URIs added since the last fetch, parses what came
        // back, finds the partial paths the additions make possible, and collects the URIs of the
        // added certificates. The source is off the environment only while a fetch adds to it: the
        // fetcher and the partial-path search take the environment and the source separately. It
        // is back before a pass runs, and stays set when the loop returns.
        let cps = self.settings();
        let mut uris: Vec<String> = vec![];
        // How many of `uris` have been passed to the fetcher. Every fetch takes exactly the URIs past
        // this point and then moves it to the end, so no URI is fetched twice in a run.
        let mut uris_fetched = 0;
        let mut summary = DynamicBuildSummary {
            attempts: 0,
            uris_requested: 0,
            certificates_added: 0,
            stop: DynamicBuildStop::PathLengthLimit,
        };
        let last_pass = usize::from(PS_MAX_PATH_LENGTH_CONSTRAINT - 2);
        let max_fetched_certs = cps.get_max_aia_sia_certs();

        for pass in 0..=last_pass {
            // The source as the pass found it. On the first pass the threshold is zero, so every path is
            // found; after that it is this size, so only paths through what this pass fetches are.
            let pool_before = pe.certificate_source().map_or(0, CertSource::len);
            let threshold = if 0 == pass { 0 } else { pool_before };

            if 0 < pass {
                if uris_fetched == uris.len() {
                    summary.stop = DynamicBuildStop::NoNewUris;
                    break;
                }
                // The passes bound how many fetches there are, not how much each one brings back.
                if summary.certificates_added as u64 >= max_fetched_certs {
                    info!(
                        "Dynamic building fetched {} certificate(s), reaching the configured maximum ({max_fetched_certs}); stopping",
                        summary.certificates_added
                    );
                    summary.stop = DynamicBuildStop::FetchLimit;
                    break;
                }
                if pe.certificate_source().is_none() {
                    summary.stop = DynamicBuildStop::NoCertificateSource;
                    break;
                }
                if 1 < pe.num_certificate_sources() {
                    summary.stop = DynamicBuildStop::MultipleCertificateSources;
                    break;
                }
                let fresh = &uris[uris_fetched..];
                summary.uris_requested += fresh.len();

                // The source is back on the environment when `taken` goes out of scope at the end of
                // this block, by the `break` below, or with the run's future dropped mid-fetch.
                let (fetched, added) = {
                    let Some(mut taken) = TakenSource::take(pe) else {
                        summary.stop = DynamicBuildStop::NoCertificateSource;
                        break;
                    };
                    let (pe, pool) = taken.parts();
                    let fetched = fetcher.fetch(pe, fresh, pool).await;
                    uris_fetched = uris.len();

                    // Whatever the fetch appended is parsed and searched even when the fetch then
                    // failed, so that the source left registered is always a consistent one: every
                    // buffer parsed and the partial paths covering all of them, which is what
                    // serializing it as a store needs. CertificateFetcher is public and holds
                    // `&mut CertSource`, so a fetcher can replace or shrink the pool; that is counted
                    // as nothing added rather than underflowing.
                    let added = pool.len().saturating_sub(pool_before);
                    summary.certificates_added += added;
                    if 0 < added {
                        info!("Pass {pass} added {added} certificate(s) to the pool");
                        // Parses only what was appended since the last call, then reindexes. A
                        // certificate that does not parse or is not valid at the time of interest is
                        // not an error here: `initialize` logs it and records it as unusable. An
                        // error means the source itself is in an unknown state, and nothing can be
                        // built on that.
                        if let Err(e) = pool.initialize(cps) {
                            error!(
                                "CertSource::initialize failed after pass {pass}: {e}; stopping, and the pool is not usable"
                            );
                            summary.stop = DynamicBuildStop::PoolInvalid(e);
                            break;
                        }
                        // Only the paths through what was appended are searched for; the source's
                        // existing paths stay as they are. The search reads the source it is given,
                        // not the environment's.
                        pool.expand_partial_paths(pe, cps);
                        collect_uris_from_aia_and_sia_for_graph_build(
                            pool.certs(),
                            &mut uris,
                            pool_before,
                        );
                    }
                    (fetched, added)
                };

                if let Err(e) = fetched {
                    error!("Failed to fetch fresh URIs with {e:?}");
                    summary.stop = DynamicBuildStop::FetchFailed(e);
                    break;
                }
                if 0 == added {
                    debug!("Nothing was added to the certificate pool on pass {pass}; stopping");
                    summary.stop = DynamicBuildStop::NothingAdded;
                    break;
                }
            }

            summary.attempts += 1;
            if self.process(&*pe, &mut state, threshold, &mut uris).await {
                summary.stop = DynamicBuildStop::Definitive;
                break;
            }
        }
        summary
    }

    /// Makes one pass over `targets` against the certificate sources registered on `pe`, without
    /// fetching, checking revocation with `check_revocation_local`, and tells `observer` what
    /// happened.
    ///
    /// Synchronous and available in every build, including one without `std`, which is what it is
    /// for. [`PathRecord::duration`] is `None`.
    pub fn run_local(
        &self,
        pe: &PkiEnvironment,
        targets: &[PDVCertificate],
        stapler: &mut impl Stapler,
        observer: &mut impl LocalBuildObserver,
    ) {
        let mut state = BuildAndValidateState {
            targets,
            states: vec![TargetState::new(); targets.len()],
            stapler,
            observer,
        };
        // Nothing is fetched, so the URIs the pass collects go nowhere.
        self.process_local(pe, &mut state, &mut vec![]);
    }

    /// Discovers the paths for `target` on this pass: skips a target already settled, asks the
    /// builder for the target's paths under `threshold`, settles a target the builder rejected, and
    /// collects the target's own AIA and SIA URIs whenever it did not, and those of its prospective
    /// issuers in the sources when no path was found.
    fn discover_paths(
        &self,
        pe: &PkiEnvironment,
        target: &PDVCertificate,
        state: &mut TargetState,
        threshold: usize,
        uris: &mut Vec<String>,
    ) -> PathDiscoveryAttempt {
        if state.is_settled() {
            return PathDiscoveryAttempt::AlreadySettled;
        }

        let mut paths: Vec<CertificationPath> = vec![];
        let built = pe.get_paths_for_target(
            target,
            &mut paths,
            threshold,
            self.cps.get_time_of_interest(),
        );
        // A check rejected the target itself, which no fetch can change, so nothing is collected
        // for it.
        if let Err(e @ Error::PathValidation(_)) = built {
            state.mark_settled();
            return PathDiscoveryAttempt::Rejected(e);
        }

        // Collected on every pass that gets this far, paths or not: a target whose paths so far all
        // failed may still need an issuer they do not reach.
        collect_uris_from_aia_and_sia(target, uris);

        // Nothing to build from, or nothing found: the same outcome as no paths, with the error
        // handed back for the observer.
        let error = match built {
            Ok(()) if !paths.is_empty() => return PathDiscoveryAttempt::Found(paths),
            Ok(()) => None,
            Err(e) => {
                debug!("No certification path for the target: {e:?}");
                Some(e)
            }
        };
        // The sources may already hold the target's issuer, or more of the chain, without the link
        // that joins it to an anchor. Its URIs are what lead to that link; the target's own lead
        // back to what is already held, and a fetch that adds nothing ends the run.
        collect_uris_from_prospective_issuers(pe, target, uris);
        PathDiscoveryAttempt::NoPaths(error)
    }

    /// One pass over every target against the sources registered on `pe`, with
    /// `check_revocation_local`.
    pub(crate) fn process_local<S: Stapler, O: LocalBuildObserver>(
        &self,
        pe: &PkiEnvironment,
        state: &mut BuildAndValidateState<'_, S, O>,
        uris: &mut Vec<String>,
    ) {
        for i in 0..state.targets.len() {
            let paths =
                match self.discover_paths(pe, &state.targets[i], &mut state.states[i], 0, uris) {
                    PathDiscoveryAttempt::Found(paths) => paths,
                    PathDiscoveryAttempt::Rejected(e) => {
                        state.observer.rejected(i, &e);
                        continue;
                    }
                    PathDiscoveryAttempt::NoPaths(error) => {
                        state.observer.no_paths(pe, i, error.as_ref());
                        continue;
                    }
                    PathDiscoveryAttempt::AlreadySettled => continue,
                };

            let found = paths.len();
            let mut repeats = 0;
            let mut validated = 0;
            let target_state = &mut state.states[i];
            for mut path in paths {
                if !target_state.add_path(&path) {
                    repeats += 1;
                    continue;
                }
                validated += 1;
                let index = target_state.paths_tried() - 1;
                state.stapler.staple(&mut path);
                let (path_cps, results, outcome) = validate_one_path_local(pe, &self.cps, &path);
                let settled = target_state.settle(self.stop, &outcome);
                state.observer.path(
                    pe,
                    &PathRecord {
                        target: i,
                        index,
                        path: &path,
                        cps: &path_cps,
                        results: &results,
                        outcome: &outcome,
                        duration: None,
                    },
                );
                if settled {
                    break;
                }
                // The path did not settle the target, and it may yet through a different
                // certificate one of this path's certificates points to.
                collect_uris_from_path(&path, uris);
            }
            state.observer.paths_found(i, found, repeats, validated);
        }
    }

    /// One pass over every target against the sources registered on `pe`, finding only paths
    /// through certificates at or past `threshold`, with `check_revocation`: the asynchronous twin
    /// of [`process_local`](Self::process_local), made on each pass of `run`. Returns whether every target
    /// is settled.
    pub(crate) async fn process<S: Stapler, O: BuildObserver>(
        &self,
        pe: &PkiEnvironment,
        state: &mut BuildAndValidateState<'_, S, O>,
        threshold: usize,
        uris: &mut Vec<String>,
    ) -> bool {
        for i in 0..state.targets.len() {
            let paths = match self.discover_paths(
                pe,
                &state.targets[i],
                &mut state.states[i],
                threshold,
                uris,
            ) {
                PathDiscoveryAttempt::Found(paths) => paths,
                PathDiscoveryAttempt::Rejected(e) => {
                    state.observer.rejected(i, &e);
                    continue;
                }
                PathDiscoveryAttempt::NoPaths(error) => {
                    state.observer.no_paths(pe, i, error.as_ref());
                    continue;
                }
                PathDiscoveryAttempt::AlreadySettled => continue,
            };

            let found = paths.len();
            let mut repeats = 0;
            let mut validated = 0;
            let target_state = &mut state.states[i];
            for mut path in paths {
                if !target_state.add_path(&path) {
                    repeats += 1;
                    continue;
                }
                validated += 1;
                let index = target_state.paths_tried() - 1;
                #[cfg(feature = "std")]
                let start = std::time::Instant::now();
                state.stapler.staple(&mut path);
                // Without `std` there is no clock and no asynchronous revocation check, so the
                // path is validated as `run_local` validates it.
                #[cfg(feature = "std")]
                let (path_cps, results, outcome) =
                    crate::validate_one_path(pe, &self.cps, &path).await;
                #[cfg(not(feature = "std"))]
                let (path_cps, results, outcome) = validate_one_path_local(pe, &self.cps, &path);
                #[cfg(feature = "std")]
                let duration = Some(start.elapsed());
                #[cfg(not(feature = "std"))]
                let duration = None;
                let settled = target_state.settle(self.stop, &outcome);
                state
                    .observer
                    .path(
                        pe,
                        &PathRecord {
                            target: i,
                            index,
                            path: &path,
                            cps: &path_cps,
                            results: &results,
                            outcome: &outcome,
                            duration,
                        },
                    )
                    .await;
                if settled {
                    break;
                }
                // The path did not settle the target, and it may yet through a different
                // certificate one of this path's certificates points to.
                collect_uris_from_path(&path, uris);
            }
            state.observer.paths_found(i, found, repeats, validated);
        }
        state.states.iter().all(TargetState::is_settled)
    }
}
