//! Provides support for validating a certificate in no-std context

#![cfg(any(not(feature = "std"), doc))]

use crate::{
    report::{NoPathsContext, TargetStatus},
    stats::PathValidationStats,
    Pittv3Args,
};
use certval::*;
use log::{error, info};

#[cfg(feature = "std_app")]
use crate::pitt_log::{log_path, PathLogDetails};

/// What `validate_cert` records of a run: the counters and results in `stats`, the path logs under
/// `std_app`, the no-paths diagnosis and the rejection reason.
struct Recorder<'r> {
    cert_filename: &'r str,
    target: &'r PDVCertificate,
    time_of_interest: TimeOfInterest,
    stats: &'r mut PathValidationStats,
    #[cfg_attr(not(feature = "std_app"), allow(dead_code))]
    args: &'r Pittv3Args,
    outcome: Result<()>,
}

impl LocalBuildObserver for Recorder<'_> {
    #[cfg_attr(not(feature = "std_app"), allow(unused_variables))]
    fn path(&mut self, pe: &PkiEnvironment, record: &PathRecord<'_>) {
        let path = record.path;
        info!(
            "Validated {} certificate path for {}",
            (path.intermediates.len() + 2),
            path.target.decoded().tbs_certificate().subject()
        );

        #[cfg(feature = "std_app")]
        log_path(
            pe,
            &self.args.results_folder,
            path,
            record.index,
            &PathLogDetails {
                cpr: Some(record.results),
                cps: Some(record.cps),
                // No clock in a no-std build, so nothing here times a path, and no URI checks
                // either: they retrieve, and this is the build that cannot.
                ..Default::default()
            },
        );

        self.stats.results.push(record.results.clone());
        match record.outcome {
            Ok(_) => {
                self.stats.valid_paths_per_target += 1;
                info!("Successfully validated {}", self.cert_filename);
            }
            Err(e) => {
                self.stats.invalid_paths_per_target += 1;
                info!("Failed to validate {} with {:?}", self.cert_filename, e);
            }
        }
    }

    fn paths_found(&mut self, _target: usize, found: usize, repeats: usize, _validated: usize) {
        // a path was found, so an earlier diagnosis for this target is stale
        self.stats.no_paths_hints.clear();
        self.stats.paths_per_target += found - repeats;
    }

    // Same diagnosis as the std build, from the same feature-free helper. The trust material here is
    // compiled in rather than read from folders, so the causes are narrower -- but "which piece is
    // missing" is exactly as opaque from a zero, and there is no filesystem to go rummage through.
    // Chasing is None: a no-std build has no fetching to suggest.
    fn no_paths(&mut self, pe: &PkiEnvironment, _target: usize, error: Option<&Error>) {
        match error {
            Some(e) => error!(
                "Failed to find certification paths for target with error {:?}",
                e
            ),
            None => info!("Failed to find any certification paths for target"),
        }
        self.stats.no_paths_hints =
            NoPathsContext::collect(pe, self.target, self.time_of_interest, None).hints();
        self.outcome = Err(Error::Unrecognized);
    }

    // Building refused the certificate itself (for instance, it is not valid at the time of
    // interest), which is not a want of trust material, so it is reported as the reason rather than
    // diagnosed as no paths.
    fn rejected(&mut self, _target: usize, error: &Error) {
        let reason = match error {
            Error::PathValidation(pvs) => format!("{pvs:?}"),
            other => format!("{other:?}"),
        };
        error!(
            "{}: certificate rejected during path building - {reason}",
            self.cert_filename
        );
        self.stats.no_path_reason = Some((TargetStatus::Invalid, reason));
        self.outcome = Err(*error);
    }
}

/// `validate_cert` attempts to validate the certificate notionally read from the file indicated by
/// `cert_filename` using the resources available via the
/// [`PkiEnvironment`](certval::PkiEnvironment) parameter and the settings
/// available via [`CertificationPathSettings`](certval::CertificationPathSettings)
/// parameter.
///
/// certval's [`BuildAndValidate::run_local`] builds, validates and decides when the target is
/// settled, by the same rules the `std` build's run follows; this records what it reports. So a
/// revoked end entity ends the run only when not validating all paths, a target building rejects is
/// reported as rejected rather than as having no paths, and a path whose trust anchor constraints
/// cannot be applied is reported like any other failed path.
pub(crate) fn validate_cert(
    pe: &PkiEnvironment,
    cps: &CertificationPathSettings,
    cert_filename: &str,
    target: &[u8],
    stats: &mut PathValidationStats,
    args: &Pittv3Args,
) -> Result<()> {
    let target_cert = parse_cert(target, cert_filename)?;
    info!(
        "Start building and validating path(s) for {}",
        cert_filename
    );

    stats.files_processed += 1;

    let stop = match args.validate_all {
        true => StopAt::Exhausted,
        false => StopAt::FirstValid,
    };
    let mut recorder = Recorder {
        cert_filename,
        target: &target_cert,
        time_of_interest: cps.get_time_of_interest(),
        stats,
        args,
        outcome: Ok(()),
    };
    BuildAndValidate::new(cps.clone(), stop).run_local(
        pe,
        core::slice::from_ref(&target_cert),
        &mut NoStapler,
        &mut recorder,
    );
    recorder.outcome
}

#[cfg(all(test, not(feature = "std")))]
mod tests {
    use super::*;

    const EE: &[u8] = include_bytes!("../../certval/tests/examples/amazon.com/2-target.der");

    /// Behaviour change 2 of the 2026-12-03 plan: a target building rejects (here, expired at the
    /// time of interest) is reported as rejected, with the reason, where this path used to report
    /// it as having no paths and diagnose missing trust material.
    #[test]
    fn a_target_building_rejects_is_reported_as_rejected() {
        let mut pe = PkiEnvironment::default();
        pe.populate_5280_pki_environment();
        pe.set_certificate_source(CertSource::new());
        let mut cps = CertificationPathSettings::new();
        // After the end entity's notAfter.
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(1_700_000_000).unwrap());
        let mut stats = PathValidationStats::default();

        let r = validate_cert(&pe, &cps, "ee.der", EE, &mut stats, &Pittv3Args::default());

        assert!(matches!(r, Err(Error::PathValidation(_))), "{r:?}");
        assert!(matches!(
            stats.no_path_reason,
            Some((TargetStatus::Invalid, _))
        ));
        assert!(stats.no_paths_hints.is_empty());
        assert_eq!(stats.paths_per_target, 0);
    }
}
