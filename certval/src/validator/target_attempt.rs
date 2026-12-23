//! One try at one target against the certificates available now: find its candidate paths, validate
//! the ones not tried before, decide whether the target is settled, and name the URIs worth
//! fetching if it is not.
//!
//! This is what [`BuildAndValidate`](crate::BuildAndValidate) does for each of its targets on each
//! pass. Keeping the steps here, rather than in each caller, is what keeps the rules the building
//! loop depends on in one place: which paths are found (the threshold), which have been tried (a
//! path the builder finds again is not validated again), when a target is settled ([`StopAt`]),
//! and which AIA and SIA URIs to chase. A caller that got one of those wrong would fetch for
//! nothing, validate the same path twice, or stop before the path it needed was reachable, and
//! nothing would say so.
//!
//! The steps are synchronous helpers, so the asynchronous run and the synchronous one
//! ([`run_local`](crate::BuildAndValidate::run_local)) share them.

use alloc::{collections::BTreeSet, vec::Vec};

use sha2::{Digest, Sha256};

use crate::{CertificationPath, Error, PathValidationStatus};

/// When [`BuildAndValidate`](crate::BuildAndValidate) treats a target as settled, so that it stops validating its paths and
/// asking for more to be fetched on its behalf.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StopAt {
    /// At the first path that validates, or the first that finds the target revoked, since a
    /// revoked end entity is revoked on every path. This is what a caller wants when the question is
    /// whether the target is good.
    #[default]
    FirstValid,
    /// Never on account of a path's outcome: every path found is validated, and the target keeps
    /// asking for fetches until the building loop itself runs out. This is what a caller wants when
    /// the question is which paths exist and what each one concludes, since in a cross-certified
    /// community they need not agree.
    Exhausted,
}

/// What [`BuildAndValidate`](crate::BuildAndValidate) keeps about one target from one pass to the
/// next: the paths already tried, and whether the target is settled.
///
/// A path is identified by the trust anchor followed by the intermediates in order followed by the
/// target, so two routes over the same intermediates from different anchors stay distinct: those are
/// the cross-certified routes dynamic building exists to find.
#[derive(Clone, Debug, Default)]
pub(crate) struct TargetState {
    tried: BTreeSet<Vec<u8>>,
    settled: bool,
}

impl TargetState {
    /// A target nothing has been tried for yet.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Whether the target is settled: a path validated or found it revoked under
    /// [`StopAt::FirstValid`], or building rejected the target itself. A settled target needs no
    /// further attempt, and a run makes none.
    pub(crate) fn is_settled(&self) -> bool {
        self.settled
    }

    /// How many distinct paths have been tried for the target.
    pub(crate) fn paths_tried(&self) -> usize {
        self.tried.len()
    }

    /// Settles the target whatever its paths concluded: building rejected it, and no fetch can
    /// change that.
    pub(crate) fn mark_settled(&mut self) {
        self.settled = true;
    }

    /// Decides from one path's `outcome` whether the target is now settled, as `stop` says, and
    /// records it when it is.
    pub(crate) fn settle(&mut self, stop: StopAt, outcome: &Result<(), Error>) -> bool {
        let settles = match outcome {
            Ok(()) => StopAt::FirstValid == stop,
            Err(Error::PathValidation(PathValidationStatus::CertificateRevokedEndEntity)) => {
                StopAt::FirstValid == stop
            }
            Err(_) => false,
        };
        if settles {
            self.settled = true;
        }
        settles
    }

    /// Records `path` as tried for the target, returning false when it had been tried already and
    /// is a repeat to skip.
    ///
    /// The builder finds some paths on every pass whatever the threshold (a target the anchor
    /// issued directly has a path through nothing the pool holds), so a repeat is skipped here
    /// rather than trusted not to arrive.
    pub(crate) fn add_path(&mut self, path: &CertificationPath) -> bool {
        self.tried.insert(path_fingerprint(path))
    }
}

/// What trying to discover paths for one target came to on one pass.
pub(crate) enum PathDiscoveryAttempt {
    /// Settled on an earlier pass; nothing was tried.
    AlreadySettled,
    /// Building rejected the target itself, for instance because it is not valid at the time of
    /// interest. No fetch can change that, so the target is now settled.
    Rejected(Error),
    /// No path was found. The target's own AIA and SIA URIs were collected, and those of the
    /// certificates in the sources that could sit above it. The builder's error is carried when it
    /// returned one rather than an empty list: for instance, no certificate source set.
    NoPaths(Option<Error>),
    /// The paths found, not yet checked against those already tried.
    Found(Vec<CertificationPath>),
}

/// Identifies a path by its anchor, intermediates and target, in that order.
fn path_fingerprint(path: &CertificationPath) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(path.trust_anchor.as_bytes());
    for ca in path.intermediates.iter() {
        hasher.update(ca.as_bytes());
    }
    hasher.update(path.target.as_bytes());
    hasher.finalize().to_vec()
}
