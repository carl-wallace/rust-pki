//! Server-side validation: the same synchronous path the browser runs, with the retrieving done
//! here instead of through a relay.
//!
//! Nothing in this module is an HTTP type. A test calls [`validate`] with byte strings and gets a
//! report back, which is the same shape the browser calls the shared path with -- and the reason
//! the two tiers cannot drift apart is that they call the same functions with the same certval
//! build. What differs is only who fetches.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use certval::{
    CertFile, CertSource, CertVector, CertificateFetcher, CertificationPathSettings,
    PkiEnvironment, RevocationCache,
};
// The fold half of a retrieving run is shared with the browser rather than kept here: the two tiers
// have to agree about what a retrieved body contained, and the surest way for them to agree is for
// there to be one implementation of it.
use pittv3_gui_lib::retrieval::{
    add_crl, candidate_certificates_in, harvest_revocation_work, insert_status_response,
};
use pittv3_gui_lib::validate::{
    prepare_validation_with_crypto, validate_prepared, validate_prepared_fetching,
    PreparedValidation,
};
use pittv3_lib::report::{RevocationStatus, TargetReport, ValidationReport};
use pittv3_relay::{ChaseBudget, FetchRequest, Relay};

use crate::config::{RequestLimits, ServiceState};
use crate::limit::Spend;
use crate::settings::sanitize;

/// A validation request in plain Rust: certificates as bytes, each with the name to report it
/// under.
#[derive(Clone, Debug, Default)]
pub struct ValidationInput {
    /// Certificates to validate.
    pub targets: Vec<(String, Vec<u8>)>,
    /// Trust anchors supplied by the caller, merged with any named store.
    pub trust_anchors: Vec<(String, Vec<u8>)>,
    /// CA certificates supplied by the caller, merged with any named store.
    pub cas: Vec<(String, Vec<u8>)>,
    /// Identifier of a store the service holds.
    pub store_id: Option<String>,
    /// Path settings for the run, before sanitization.
    pub settings: CertificationPathSettings,
    /// Validates every path found for a target rather than stopping at the first that validates.
    pub validate_all: bool,
}

/// A report plus what the run has to say about itself.
#[derive(Clone, Debug)]
pub struct ValidationOutcome {
    /// Result of the run.
    pub report: ValidationReport,
    /// What serving the request cost in outbound work, so a per-client limit can charge a
    /// validation what it actually retrieved rather than a flat estimate.
    pub spend: Spend,
    /// Remarks: settings that were not honored, retrievals a budget cut short, certificates that
    /// could not be parsed.
    pub notes: Vec<String>,
}

impl ValidationOutcome {
    /// Builds an outcome describing a run that could not be carried out.
    pub fn failed(message: impl Into<String>) -> Self {
        ValidationOutcome {
            report: ValidationReport::failed(message),
            notes: vec![],
            spend: Spend::default(),
        }
    }
}

/// Validates the certificates in `input`.
///
/// The run is: check the request against the caps, sanitize the settings, assemble the trust
/// material, prepare the environment, validate. When the deployment permits chasing, certval
/// follows the authority and subject information access URIs of each target that is not yet
/// settled while it builds, through the relay, and builds again through what comes back -- added
/// to the prepared environment, so nothing is prepared twice.
///
/// Revocation status is determined where the certificates say how: the shared path's
/// `check_revocation` consults a registered CRL source and the responses stapled into a path, and
/// this service fills both by retrieving the distribution points and querying the responders named
/// on the paths it built — through the relay, so the same policy and budgets govern it. See
/// `retrieve_revocation_data`, which is private to this module.
pub async fn validate(state: &ServiceState, input: ValidationInput) -> ValidationOutcome {
    let started = Instant::now();

    if let Err(message) = check_limits(&state.config.limits, &input) {
        return ValidationOutcome::failed(message);
    }

    let mut settings = input.settings.clone();
    let mut notes = sanitize(&mut settings, &state.config);

    let store = match &input.store_id {
        Some(id) => match state.stores.get(id) {
            Some(entry) => Some((
                entry.label.as_str(),
                entry.ta_cbor.as_ref(),
                entry.ca_cbor.as_ref(),
            )),
            None => return ValidationOutcome::failed(format!("unknown store: {id}")),
        },
        None => None,
    };

    // Chasing certificates has a budget of its own, at the configured limits, and so does retrieving
    // revocation data (see `run`). Sharing one let a chase that followed every URI a bridge leads to
    // spend it all, so the paths it found came back with revocation undetermined for want of budget
    // rather than of data. Finding every path is the point of chasing, so it is the sharing that
    // goes.
    let mut chase_budget = ChaseBudget::new(state.config.chase_budget.clone());
    let (targets, lines, revocation_spend) = run(
        state,
        &input,
        store,
        &settings,
        &mut notes,
        &mut chase_budget,
    )
    .await;

    notes.extend(lines);
    let toi = time_of_interest(&settings);
    // From the settings the run was made under, not from the request: a caller that asked for
    // revocation checking it did not get would still be told the run checked.
    let mut report =
        ValidationReport::from_targets(&targets, toi, Some(settings.get_check_revocation_status()));
    report.duration_ms = started.elapsed().as_millis() as u64;
    ValidationOutcome {
        report,
        notes,
        // Both budgets, which together are the whole of what the request retrieved.
        spend: {
            let chased = Spend::from(&chase_budget);
            Spend {
                retrievals: chased.retrievals + revocation_spend.retrievals,
                bytes: chased.bytes + revocation_spend.bytes,
            }
        },
    }
}

/// Prepares an environment, chases the certificates its targets lead to when the deployment permits
/// it, retrieves the revocation data the paths through it call for, and validates every target
/// against it. Returns the reports and the notes worth keeping: everything
/// preparation had to say, since that is where a run explains why it has no trust material, and the
/// complaints from validation, since its progress lines say nothing the report does not already
/// carry.
///
/// Chasing spends `chase_budget`. Revocation retrieval spends a budget of its own, at the same
/// limits, started when that retrieval starts so the time a chase took is not taken from it; what it
/// spent is returned for the request's charge.
///
/// Asynchronous only for the retrieval in the middle. Preparing and validating are the same
/// synchronous calls the browser makes, which is what keeps the two tiers from disagreeing.
async fn run(
    state: &ServiceState,
    input: &ValidationInput,
    store: Option<(&str, &[u8], &[u8])>,
    settings: &CertificationPathSettings,
    notes: &mut Vec<String>,
    chase_budget: &mut ChaseBudget,
) -> (Vec<TargetReport>, Vec<String>, Spend) {
    // A cache per request rather than one shared by the service: determinations are facts about
    // certificates and would be sound to share, but requests arrive under settings of their own --
    // including a time of interest -- and a shared cache would have to be cleared against all of
    // them. Scoping it here keeps a request's answers derived under that request's settings.
    let rev_cache = Arc::new(RevocationCache::new());
    let (mut prepared, mut lines) = match prepare_validation_with_crypto(
        store,
        &input.trust_anchors,
        &input.cas,
        settings,
        Some(&rev_cache),
        &state.config.crypto,
    ) {
        Ok((prepared, lines)) => (
            prepared,
            lines
                .iter()
                .map(|l| l.text.clone())
                .collect::<Vec<String>>(),
        ),
        Err(lines) => {
            return (
                vec![],
                lines
                    .iter()
                    .map(|l| l.text.clone())
                    .collect::<Vec<String>>(),
                Spend::default(),
            )
        }
    };

    // Before revocation retrieval, so the revocation work comes from the paths what was chased made
    // possible. The reports are discarded: the run validates again once revocation data is in.
    if state.config.allow_dynamic_build {
        let mut fetcher = RelayCertificateFetcher::new(&state.relay, chase_budget);
        validate_prepared_fetching(
            &mut prepared,
            settings,
            &input.targets,
            input.validate_all,
            false,
            &mut fetcher,
        )
        .await;
        let (added, fetch_notes) = fetcher.finish();
        notes.extend(fetch_notes);
        if added > 0 {
            notes.push(format!(
                "retrieved {added} certificate(s) in {} fetch(es)",
                chase_budget.fetches()
            ));
        }
    }

    let mut revocation_spend = Spend::default();
    if state.config.fetch_revocation_data && settings.get_check_revocation_status() {
        let mut revocation_budget = ChaseBudget::new(state.config.chase_budget.clone());
        retrieve_revocation_data(
            state,
            &prepared,
            input,
            settings,
            notes,
            &mut revocation_budget,
        )
        .await;
        revocation_spend = Spend::from(&revocation_budget);
    }

    let (targets, validation_lines) =
        validate_prepared(&prepared, settings, &input.targets, input.validate_all);
    lines.extend(
        validation_lines
            .iter()
            .filter(|l| l.class == "err")
            .map(|l| l.text.clone()),
    );
    (targets, lines, revocation_spend)
}

/// Retrieves the revocation data the certificates on the paths this environment builds call for:
/// the CRLs they name, and an OCSP response per certificate whose issuer runs a responder.
///
/// The work comes from the paths rather than from the request, so what is retrieved is what the
/// certificates actually being validated call for. Retrieval goes through the relay like every
/// other outbound request this service makes: certval here is built without `remote` and cannot
/// open a socket of its own, so the network policy and the budgets cannot be gone around.
///
/// **OCSP is retrieved first, and a CRL only for what OCSP left undetermined.** The reverse was
/// tried first, reasoning that one CRL covers every certificate its issuer published it for while a
/// responder answers about one, so a distribution point could settle several positions for the price
/// of one retrieval. Measurement said otherwise, on two independent PKIs: DoD's
/// `DODEMAILCA_63.crl` is 9.5 MB and Amazon's `r2m04.crl` is 2.24 MB, against OCSP responses of a
/// few hundred bytes — and certval consults stapled OCSP before any registered CRL source, so with
/// both in hand the OCSP always decided and the CRL was downloaded and ignored. On a bounded
/// per-request budget that is most of the budget spent on data that changes no outcome, and the
/// person waiting for a first answer waits on the download.
///
/// Knowing what OCSP settled takes a validation pass: the revocation checker writes its
/// determinations into the cache registered on the environment, and [`harvest_revocation_work`]
/// skips a certificate whose status that cache already answers. So the middle step here validates
/// and throws the reports away — they are recomputed by the caller once the CRLs are in — purely so
/// the second harvest can tell which positions still need one.
///
/// A retrieval failure is a note rather than an error throughout: an undetermined status is
/// an outcome the report expresses, and one unreachable repository should not turn a run into a
/// failure.
async fn retrieve_revocation_data(
    state: &ServiceState,
    prepared: &PreparedValidation,
    input: &ValidationInput,
    settings: &CertificationPathSettings,
    notes: &mut Vec<String>,
    budget: &mut ChaseBudget,
) -> usize {
    let work = harvest_revocation_work(prepared, settings, &input.targets);
    if work.is_empty() {
        notes.push("no revocation data to retrieve for the paths built".to_string());
        return 0;
    }

    let mut added = 0;

    // A certificate whose answer is already held is not asked about again, and neither is one whose
    // second responder would repeat a question the first has settled.
    let ocsp_sink = prepared.ocsp_responses();
    let mut responses = 0;
    for item in &work.ocsp {
        if ocsp_sink.contains(&item.key) {
            continue;
        }
        if let Err(exhausted) = budget.check() {
            notes.push(format!("stopped sending OCSP requests: {exhausted}"));
            break;
        }
        let request = FetchRequest {
            max_response_bytes: Some(budget.remaining_bytes()),
            timeout: Some(budget.remaining_time()),
            ..FetchRequest::ocsp(item.uri.clone(), item.request.clone())
        };
        match state.relay.fetch(&request).await {
            Ok(response) => {
                budget.spend(response.body.len() as u64);
                if response.status != 200 {
                    notes.push(format!(
                        "{} answered with status {}",
                        item.uri, response.status
                    ));
                    continue;
                }
                match insert_status_response(ocsp_sink, &item.key, response.body) {
                    Ok(()) => responses += 1,
                    Err(why) => notes.push(format!("{}: {why}", item.uri)),
                }
            }
            Err(e) => {
                budget.spend(e.bytes_read());
                notes.push(format!("could not reach {}: {e}", item.uri));
            }
        }
    }
    if responses > 0 {
        notes.push(format!("retrieved {responses} OCSP response(s)"));
    }

    // What OCSP settled, so the CRL half can skip it. The reports are discarded: this runs only to
    // let the revocation checker write its determinations into the cache, which the second harvest
    // reads through `get_status`. Without a cache registered nothing is recorded, the second harvest
    // returns the same work as the first, and this degrades to retrieving both -- which is the old
    // behaviour, not a failure.
    // Whether anything is still unresolved, read from the validation's own reports rather than from
    // the revocation cache. The cache would work here -- this service always registers one -- but
    // the browser cannot rely on that, since its cache is a user setting, and the two tiers have to
    // reach the same conclusion by the same means or they are not the same code.
    let crl_dp = match responses > 0 {
        true => {
            let (reports, _) =
                validate_prepared(prepared, settings, &input.targets, input.validate_all);
            // Conservative on purpose: a path with no outcomes recorded counts as unresolved, so
            // this only skips on positive evidence that every position is settled.
            let unresolved = reports.iter().any(|t| {
                t.paths.iter().any(|p| {
                    p.revocation.is_empty()
                        || p.revocation
                            .iter()
                            .any(|o| o.status == RevocationStatus::Undetermined)
                })
            });
            match unresolved {
                true => work.crl_dp.clone(),
                false => {
                    notes.push(format!(
                        "skipped {} CRL retrieval(s): OCSP settled every certificate",
                        work.crl_dp.len()
                    ));
                    vec![]
                }
            }
        }
        false => work.crl_dp.clone(),
    };

    let crl_sink = prepared.crl_source();
    for uri in &crl_dp {
        if let Err(exhausted) = budget.check() {
            notes.push(format!("stopped retrieving CRLs: {exhausted}"));
            break;
        }
        let request = FetchRequest {
            max_response_bytes: Some(budget.remaining_bytes()),
            timeout: Some(budget.remaining_time()),
            ..FetchRequest::get(uri.clone())
        };
        match state.relay.fetch(&request).await {
            Ok(response) => {
                budget.spend(response.body.len() as u64);
                if response.status != 200 {
                    notes.push(format!("{uri} answered with status {}", response.status));
                    continue;
                }
                match add_crl(crl_sink, &response.body) {
                    true => added += 1,
                    false => notes.push(format!("{uri} did not serve a CRL")),
                }
            }
            Err(e) => {
                budget.spend(e.bytes_read());
                notes.push(format!("could not retrieve {uri}: {e}"));
            }
        }
    }
    if added > 0 {
        notes.push(format!("retrieved {added} CRL(s)"));
    }

    added + responses
}

/// certval's [`CertificateFetcher`] over this service's relay, spending the request's budget.
///
/// Remembers every URI it has fetched, because certval forgets them between runs and a request is a
/// run per target. Once the budget is exhausted it says so once and adds nothing more, which ends
/// the run: certval stops when a fetch adds nothing. A URI that fails is a note rather than an
/// error, since one broken repository should not end a search other URIs may yet complete, and a
/// certificate the pool already holds is not added again.
struct RelayCertificateFetcher<'a> {
    relay: &'a Relay,
    budget: &'a mut ChaseBudget,
    fetched: BTreeSet<String>,
    stopped: bool,
    added: usize,
    notes: Vec<String>,
}

impl<'a> RelayCertificateFetcher<'a> {
    fn new(relay: &'a Relay, budget: &'a mut ChaseBudget) -> Self {
        RelayCertificateFetcher {
            relay,
            budget,
            fetched: BTreeSet::new(),
            stopped: false,
            added: 0,
            notes: vec![],
        }
    }

    /// How many certificates the fetching added, and what it had to say.
    fn finish(self) -> (usize, Vec<String>) {
        (self.added, self.notes)
    }
}

impl CertificateFetcher for RelayCertificateFetcher<'_> {
    async fn fetch(
        &mut self,
        _pe: &PkiEnvironment,
        uris: &[String],
        cert_source: &mut CertSource,
    ) -> certval::Result<()> {
        let mut added: Vec<Vec<u8>> = vec![];
        for uri in uris {
            if self.stopped {
                break;
            }
            if self.fetched.contains(uri) {
                continue;
            }
            if let Err(exhausted) = self.budget.check() {
                self.notes.push(format!("stopped retrieving: {exhausted}"));
                self.stopped = true;
                break;
            }
            self.fetched.insert(uri.clone());

            let request = FetchRequest {
                max_response_bytes: Some(self.budget.remaining_bytes()),
                timeout: Some(self.budget.remaining_time()),
                ..FetchRequest::get(uri.clone())
            };
            let response = match self.relay.fetch(&request).await {
                Ok(r) => r,
                Err(e) => {
                    self.budget.spend(e.bytes_read());
                    self.notes.push(format!("could not retrieve {uri}: {e}"));
                    continue;
                }
            };
            self.budget.spend(response.body.len() as u64);
            if response.status != 200 {
                self.notes
                    .push(format!("{uri} answered with status {}", response.status));
                continue;
            }

            for (index, der) in candidate_certificates_in(&response.body)
                .into_iter()
                .enumerate()
            {
                let held = added.contains(&der)
                    || cert_source
                        .certs()
                        .iter()
                        .flatten()
                        .any(|c| c.as_bytes() == der.as_slice());
                if !held {
                    self.added += 1;
                    added.push(der.clone());
                    cert_source.push(CertFile {
                        filename: format!("{uri}#{index}"),
                        bytes: der,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Rejects a request that exceeds the caps before any work is scheduled for it.
fn check_limits(limits: &RequestLimits, input: &ValidationInput) -> Result<(), String> {
    if input.targets.is_empty() {
        return Err("no target certificates were supplied".to_string());
    }
    if input.targets.len() > limits.max_targets {
        return Err(format!(
            "too many targets: {} exceeds the limit of {}",
            input.targets.len(),
            limits.max_targets
        ));
    }
    if input.trust_anchors.len() > limits.max_trust_anchors {
        return Err(format!(
            "too many trust anchors: {} exceeds the limit of {}",
            input.trust_anchors.len(),
            limits.max_trust_anchors
        ));
    }
    if input.cas.len() > limits.max_cas {
        return Err(format!(
            "too many CA certificates: {} exceeds the limit of {}",
            input.cas.len(),
            limits.max_cas
        ));
    }
    for (name, der) in input
        .targets
        .iter()
        .chain(input.trust_anchors.iter())
        .chain(input.cas.iter())
    {
        if der.len() > limits.max_certificate_bytes {
            return Err(format!(
                "{name} is {} bytes, over the {}-byte limit for one certificate",
                der.len(),
                limits.max_certificate_bytes
            ));
        }
    }
    Ok(())
}

/// Returns the time the run validated against, for stamping the report.
///
/// This is the accessor `check_validity` itself consults, so the report names the value that
/// decided the check rather than a second opinion about it. It resolves three ways: the time the
/// settings state, `now()` when they state none and certval was built with `std`, and **0 when they
/// state none and it was not** — the case that matters here, since a `no_std` build has no clock,
/// the validity check is skipped, and 0 is what `ValidationReport::time_of_interest` documents as
/// "validity checking was disabled" and what the frontends render as "disabled".
///
/// Substituting the current time for that 0 is what this used to do, and it reported a check that
/// had not happened.
fn time_of_interest(settings: &CertificationPathSettings) -> u64 {
    settings.get_time_of_interest().as_unix_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use certval::TimeOfInterest;

    #[test]
    fn a_bare_certificate_and_a_message_both_yield_certificates() {
        // Neither parses as a message, so the SEQUENCE fallback applies to the first and the
        // second is not a certificate at all.
        assert_eq!(
            candidate_certificates_in(&[0x30, 0x03, 0x02, 0x01, 0x01]).len(),
            1
        );
        assert!(candidate_certificates_in(b"<html>not a certificate</html>").is_empty());
        assert!(candidate_certificates_in(&[]).is_empty());
    }

    #[test]
    fn limits_reject_before_work_is_scheduled() {
        let limits = RequestLimits {
            max_targets: 1,
            max_certificate_bytes: 4,
            ..Default::default()
        };

        let empty = ValidationInput::default();
        assert!(check_limits(&limits, &empty).is_err());

        let two = ValidationInput {
            targets: vec![("a".to_string(), vec![0x30]), ("b".to_string(), vec![0x30])],
            ..Default::default()
        };
        assert!(check_limits(&limits, &two).is_err());

        let large = ValidationInput {
            targets: vec![("a".to_string(), vec![0x30; 5])],
            ..Default::default()
        };
        assert!(check_limits(&limits, &large).is_err());

        let acceptable = ValidationInput {
            targets: vec![("a".to_string(), vec![0x30; 4])],
            ..Default::default()
        };
        assert!(check_limits(&limits, &acceptable).is_ok());
    }

    /// The stamp is whatever the accessor resolves, unaltered. Here that is 0 — certval is built
    /// without `std` in this crate, so settings stating no time of interest resolve to a disabled
    /// one, the validity check is skipped, and `ValidationReport::time_of_interest` documents 0 as
    /// exactly that. The previous version replaced this 0 with the current time, which reported a
    /// check the run had not made; a request reaching `/api/validate` no longer arrives this way
    /// (`settings::defaults` states the time), but any other caller still can.
    #[test]
    fn disabled_toi_test() {
        let mut settings = CertificationPathSettings::default();
        assert_eq!(time_of_interest(&settings), 0);

        settings.set_time_of_interest(TimeOfInterest::from_unix_secs(1_700_000_000).unwrap());
        assert_eq!(time_of_interest(&settings), 1_700_000_000);
    }

    /// The settings a request actually runs under state a time, so the report names it rather than
    /// reporting the run as unchecked -- the pairing of `settings::defaults` with the accessor
    /// above, which is what keeps a stamped report and a performed check in agreement.
    #[test]
    fn service_supplied_toi_test() {
        assert!(time_of_interest(&crate::settings::with_defaults(None)) > 0);
    }
}
