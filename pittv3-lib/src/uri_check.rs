//! Standalone "Check URIs in certificate" diagnostic (the SIA/AIA URI checker).
//!
//! This reproduces the PITTv1/PITTv2 Tools/Analysis "Check URIs in certificate" feature: given a
//! single target certificate (and, optionally, its issuer), every HTTP URI carried in the target's
//! AIA, SIA, CRL DP and freshest-CRL extensions is fetched and evaluated *relative to the target*,
//! independent of certification path processing. It is a reachability + correctness diagnostic, not
//! a path build; nothing here consults a trust anchor store or builds a graph.
//!
//! The algorithm mirrors PITTv2's `CheckAllUrisInCert` (see the legacy C++ in
//! `PITTv2Utils.cpp`). Extensions are processed in order AIA, SIA, CRL DP, freshest CRL, keeping a
//! running list of every certificate fetched from AIA/SIA so a CRL signature can be checked against a
//! discovered issuer when one was not supplied. AIA caIssuers URIs are processed before AIA OCSP
//! URIs so an auto-discovered issuer is available to the OCSP check.
//!
//! Per-URI outcomes follow PITTv2's result taxonomy ([`UriStatus`]). Signature verification, OCSP
//! and CRL retrieval reuse certval's public APIs; certval itself is unchanged.

extern crate alloc;

#[cfg(feature = "remote")]
use alloc::format;
use alloc::string::String;
#[cfg(feature = "remote")]
use alloc::string::ToString;
#[cfg(feature = "remote")]
use alloc::vec;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use certval::{get_certificate_from_trust_anchor, PDVTrustAnchorChoice};
use der::Encode;

use crate::report::CertSummary;

/// Which extension carried a URI. Rendered in the "Extension" column of the results grid.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum UriExtension {
    /// authorityInfoAccess caIssuers
    Aia,
    /// authorityInfoAccess OCSP
    Ocsp,
    /// subjectInfoAccess caRepository
    Sia,
    /// cRLDistributionPoints
    CrlDp,
    /// freshestCRL
    FreshestCrl,
}

impl UriExtension {
    /// Short label matching the PITTv2 "Extension" column.
    pub fn label(&self) -> &'static str {
        match self {
            UriExtension::Aia => "AIA",
            UriExtension::Ocsp => "AIA",
            UriExtension::Sia => "SIA",
            UriExtension::CrlDp => "CRL DP",
            UriExtension::FreshestCrl => "Freshest CRL",
        }
    }
}

/// What a URI check should do beyond the certificate it is handed.
///
/// Grouped because `check_uris_in_cert` was at seven arguments and the trust-anchor question had to
/// be one of them: see [`is_trust_anchor`](Self::is_trust_anchor).
#[derive(Clone, Copy, Debug, Default)]
pub struct UriCheckOptions<'a> {
    /// Adopt the first AIA caIssuers pointer that yields the issuer, when no issuer was supplied.
    pub auto_discover: bool,
    /// Treat this certificate as the trust anchor of the path being checked: scan its SIA and
    /// nothing else. It has no issuer above it, so AIA names nothing worth following, and its own
    /// revocation is not a question path validation asks.
    ///
    /// **Stated by the caller rather than derived from the environment, and that distinction is not
    /// academic.** Asking `get_trust_anchor_for_target` answers "is this certificate an anchor
    /// *somewhere*", which is a different question from "is it the anchor *here*". A cross-certified
    /// root is both: an anchor in its own right and an intermediate when some other root issued it.
    /// Deriving the answer suppressed the AIA and CRL DP checks on `Microsoft TLS RSA Root G2`
    /// appearing mid-path under a DigiCert root -- the position where those extensions matter most,
    /// because there the certificate is being validated rather than trusted.
    pub is_trust_anchor: bool,
    /// Hosts or URIs to skip, reported as blocklisted rather than fetched.
    pub blocklist: &'a [String],
}

/// The certificate a trust anchor carries, DER-encoded, or `None` when it carries none —
/// **the key a URI report is filed under, and nothing more.**
///
/// An anchor is held as its `TrustAnchorChoice` encoding: a certificate outright in the
/// `certificate` variant, and one wrapped in the `taInfo` variant, which is the form a `.ta` file
/// and a DoD InstallRoot stream both store. A `taInfo` carrying only a name and a public key has no
/// certificate to give, and neither has the `tbsCert` variant, which nothing produces.
///
/// **Not for validation.** A `TrustAnchorInfo` carries `CertPathControls` — the policy set, policy
/// flags, name constraints and path length an RFC 5937 run enforces — and none of that is in the
/// certificate it wraps. Substituting the certificate for the anchor anywhere on the validation
/// path would discard those constraints silently, which is the opposite of what an anchor that
/// bothers to state them is asking for. Path validation takes the `PDVTrustAnchorChoice` whole.
///
/// The re-encoded certificate is the right identity for a per-certificate record: the same
/// certificate met as an intermediate on another path must produce the same bytes, or the record
/// describes the role rather than the material.
pub fn anchor_certificate_der(ta: &PDVTrustAnchorChoice) -> Option<Vec<u8>> {
    get_certificate_from_trust_anchor(ta.decoded()).and_then(|cert| cert.to_der().ok())
}

/// The URI check results for one run, keyed by the certificate they describe.
///
/// **One entry per distinct certificate, not per position on a path.** A URI's reachability during a
/// run is a single fact, and an intermediate common to forty paths would otherwise be fetched forty
/// times to learn it forty times over. The result is then rendered into every path the certificate
/// appears on, so each path's log still reads on its own without the reader holding another page.
///
/// Keyed by the certificate's own DER because that is what every caller has in hand -- a path holds
/// encoded anchors and `PDVCertificate` buffers, not identifiers -- and because two certificates
/// that differ at all are different certificates for this purpose.
#[derive(Clone, Debug, Default)]
pub struct UriCheckReports(alloc::collections::BTreeMap<Vec<u8>, UriCheckReport>);

impl UriCheckReports {
    /// Whether this certificate has already been checked, so a caller can skip fetching for it.
    pub fn contains(&self, der: &[u8]) -> bool {
        self.0.contains_key(der)
    }

    /// Records the report for a certificate.
    pub fn insert(&mut self, der: Vec<u8>, report: UriCheckReport) {
        self.0.insert(der, report);
    }

    /// The report for a certificate, if it was checked.
    pub fn get(&self, der: &[u8]) -> Option<&UriCheckReport> {
        self.0.get(der)
    }

    /// Whether anything was checked at all, so a renderer can leave the section out entirely rather
    /// than emit an empty heading.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Per-URI outcome, mirroring PITTv2's `URIResult` enum. The stringified names match PITTv2's result
/// column so existing muscle memory (and logs) carry over.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum UriStatus {
    /// URI could not be retrieved.
    NotAvailable,
    /// Retrieved artifact does not correspond to the target certificate.
    IncorrectData,
    /// Retrieved artifact corresponds to the target certificate.
    CorrectData,
    /// Retrieved certificate collection includes a self-signed certificate.
    Warning,
    /// AIA/SIA carried a URI under an access method this checker does not handle.
    UnknownAccessMethod,
    /// URI host is on the configured blocklist.
    BlacklistedHost,
    /// A CRL was obtained but not inspected because no issuer certificate was available.
    CrlNotCheckedNoIssuerCert,
    /// OCSP responder certificate does not share a policy with the target certificate.
    ResponderCertPolicyError,
    /// Target has no cRLDistributionPoints extension (and is not a trust anchor).
    WarningMissingCrlDp,
    /// Target has no authorityInfoAccess extension (and is not a trust anchor).
    WarningMissingAia,
}

impl UriStatus {
    /// PITTv2-compatible result string.
    pub fn label(&self) -> &'static str {
        match self {
            UriStatus::NotAvailable => "URI_NOT_AVAILABLE",
            UriStatus::IncorrectData => "URI_INCORRECT_DATA",
            UriStatus::CorrectData => "URI_CORRECT_DATA",
            UriStatus::Warning => "URI_WARNING",
            UriStatus::UnknownAccessMethod => "URI_INCORRECT_ACCESS_METHOD",
            UriStatus::BlacklistedHost => "URI_BLACKLISTED_HOST",
            UriStatus::CrlNotCheckedNoIssuerCert => "URI_CRL_NOT_CHECKED_NO_ISSUER_CERT",
            UriStatus::ResponderCertPolicyError => "URI_RESPONDER_CERT_POLICY_ERROR",
            UriStatus::WarningMissingCrlDp => "URI_WARNING_MISSING_CRLDP",
            UriStatus::WarningMissingAia => "URI_WARNING_MISSING_AIA",
        }
    }
}

/// One row of the results grid: URI, extension it came from, outcome, and elapsed fetch time.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UriCheckResult {
    /// The URI checked (or a synthetic `<AIA URI not found>` / `<CRL DP URI not found>` marker).
    pub uri: String,
    /// Extension that carried the URI.
    pub extension: UriExtension,
    /// Outcome of the check.
    pub status: UriStatus,
    /// Elapsed time, in milliseconds, spent retrieving the URI (0 for synthetic rows).
    pub timing_ms: u64,
    /// Optional human-readable detail (e.g. number of certs fetched, error text).
    pub detail: Option<String>,
}

/// Full result of a "Check URIs in certificate" run over one target certificate. Serde-serializable
/// so the CLI, desktop GUI and any future frontend share one representation.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UriCheckReport {
    /// Summary of the target certificate; empty when the target could not be parsed.
    pub target: CertSummary,
    /// Summary of the issuer certificate, when supplied or auto-discovered.
    pub issuer: Option<CertSummary>,
    /// True when the issuer was auto-discovered from an AIA caIssuers pointer rather than supplied.
    pub issuer_auto_discovered: bool,
    /// One row per URI checked, in processing order (AIA, SIA, CRL DP, freshest CRL).
    pub results: Vec<UriCheckResult>,
    /// Fatal error (e.g. the target certificate failed to parse); when set, `results` is empty.
    pub error: Option<String>,
}

impl UriCheckReport {
    /// Constructs a report carrying only a fatal error.
    pub fn failed(message: impl Into<String>) -> Self {
        UriCheckReport {
            error: Some(message.into()),
            ..Default::default()
        }
    }

    /// Renders the report as a fixed-width table (URI | Result | Timing (ms) | Extension), matching
    /// the columns of the PITTv2 "Check URIs" dialog. Shared by the CLI and any text frontend.
    pub fn to_table_string(&self) -> String {
        use core::fmt::Write as _;

        let mut out = String::new();
        let _ = writeln!(out, "Target: {}", self.target.subject);
        if let Some(iss) = &self.issuer {
            let disc = if self.issuer_auto_discovered {
                " (auto-discovered)"
            } else {
                ""
            };
            let _ = writeln!(out, "Issuer: {}{}", iss.subject, disc);
        }
        if let Some(err) = &self.error {
            let _ = writeln!(out, "Error: {err}");
            return out;
        }
        if self.results.is_empty() {
            let _ = writeln!(out, "No URIs found to check.");
            return out;
        }

        let uri_w = self
            .results
            .iter()
            .map(|r| r.uri.len())
            .max()
            .unwrap_or(3)
            .max(3);
        let res_w = self
            .results
            .iter()
            .map(|r| r.status.label().len())
            .max()
            .unwrap_or(6)
            .max(6);
        let _ = writeln!(
            out,
            "{:<uri_w$}  {:<res_w$}  {:>11}  Extension",
            "URI",
            "Result",
            "Timing (ms)",
            uri_w = uri_w,
            res_w = res_w
        );
        for r in &self.results {
            let _ = writeln!(
                out,
                "{:<uri_w$}  {:<res_w$}  {:>11}  {}",
                r.uri,
                r.status.label(),
                r.timing_ms,
                r.extension.label(),
                uri_w = uri_w,
                res_w = res_w
            );
        }
        out
    }
}

/// What one retrieval produced: whether it succeeded, the bytes, and how long it took.
///
/// Timing belongs to the fetcher rather than to the checker because the clock does: `std::time::Instant`
/// panics under wasm, where `web_time` is the equivalent. Returning it here keeps every platform
/// detail on the far side of this trait.
#[derive(Clone, Debug, Default)]
pub struct FetchOutcome {
    /// Whether the retrieval produced a usable body.
    pub ok: bool,
    /// The bytes retrieved; empty when `ok` is false.
    pub body: Vec<u8>,
    /// Elapsed time for the retrieval, in milliseconds, as the results grid reports it.
    pub elapsed_ms: u64,
}

/// The time and size limits one retrieval runs under, read from the same settings validation reads
/// for the same kind of retrieval, so the checker and a validation run agree on whether a URI is
/// available.
#[derive(Clone, Copy, Debug)]
pub struct FetchLimits {
    /// Bound on the whole retrieval, connection setup included.
    pub timeout: core::time::Duration,
    /// Bound on the body, enforced as it streams.
    pub max_bytes: u64,
}

impl FetchLimits {
    /// Limits for a CRL: `PS_CRL_TIMEOUT` and `PS_MAX_CRL_FETCH_BYTES`.
    pub fn crl(cps: &certval::CertificationPathSettings) -> Self {
        FetchLimits {
            timeout: cps.get_crl_timeout(),
            max_bytes: cps.get_max_crl_fetch_bytes(),
        }
    }

    /// Limits for an OCSP request: `PS_OCSP_TIMEOUT` and `PS_MAX_OCSP_FETCH_BYTES`.
    pub fn ocsp(cps: &certval::CertificationPathSettings) -> Self {
        FetchLimits {
            timeout: cps.get_ocsp_timeout(),
            max_bytes: cps.get_max_ocsp_fetch_bytes(),
        }
    }

    /// Limits for an AIA or SIA artifact: `PS_AIA_TIMEOUT` and `PS_MAX_AIA_FETCH_BYTES`.
    pub fn aia(cps: &certval::CertificationPathSettings) -> Self {
        FetchLimits {
            timeout: cps.get_aia_timeout(),
            max_bytes: cps.get_max_aia_fetch_bytes(),
        }
    }
}

/// How the URI checker reaches a repository.
///
/// The checker cannot hoist its retrievals the way the revocation harvest does: certificates fetched
/// from AIA and SIA accumulate as it goes, and an issuer discovered part-way through is what the
/// later CRL and OCSP checks are verified against. The fetching is therefore injected rather than
/// lifted out, which is also what lets a browser supply a relay where a command line supplies an
/// HTTP client.
pub trait UriFetcher {
    /// Retrieves a URI. Implementations report failure rather than erroring: an unreachable
    /// repository is an outcome this tool exists to report, not a fault in the run.
    fn get(
        &self,
        uri: &str,
        limits: FetchLimits,
    ) -> impl core::future::Future<Output = FetchOutcome>;

    /// Posts a DER-encoded OCSP request to a responder and returns its answer.
    fn post_ocsp(
        &self,
        uri: &str,
        request: &[u8],
        limits: FetchLimits,
    ) -> impl core::future::Future<Output = FetchOutcome>;
}

#[cfg(feature = "revocation")]
pub use check_impl::check_uris_in_cert;
#[cfg(feature = "remote")]
pub use remote_impl::{check_uris_from_bytes, ReqwestFetcher};

#[cfg(feature = "revocation")]
mod check_impl {
    use super::*;
    use crate::der_or_pem::maybe_pem;

    use certval::*;

    use cms::content_info::ContentInfo;
    use cms::signed_data::SignedData;
    use const_oid::db::rfc5912::{
        ID_AD_CA_ISSUERS, ID_AD_CA_REPOSITORY, ID_AD_OCSP, ID_CE_CRL_DISTRIBUTION_POINTS,
        ID_CE_FRESHEST_CRL, ID_PE_AUTHORITY_INFO_ACCESS, ID_PE_SUBJECT_INFO_ACCESS,
    };
    use der::{Decode, Encode};
    use x509_cert::crl::CertificateList;
    use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};

    /// Checks every HTTP URI carried in the target certificate's AIA, SIA, CRL DP and freshest-CRL
    /// extensions and returns a per-URI reachability + correctness report modeled on PITTv2's
    /// "Check URIs in certificate" feature.
    ///
    /// `issuer_der`, when present, enables CRL-signature verification and OCSP checking. When it is
    /// absent and `auto_discover` is true, the first AIA caIssuers pointer that yields the issuer is
    /// adopted for those checks. `blocklist` names hosts/URIs to skip (reported as blocklisted).
    pub async fn check_uris_in_cert<F: UriFetcher>(
        pe: &PkiEnvironment,
        cps: &CertificationPathSettings,
        fetcher: &F,
        target_der: &[u8],
        issuer_der: Option<&[u8]>,
        opts: UriCheckOptions<'_>,
    ) -> UriCheckReport {
        let UriCheckOptions {
            auto_discover,
            is_trust_anchor: is_ta,
            blocklist,
        } = opts;
        // Whichever encoding the caller's file held. See `crate::der_or_pem`: a DER-only parse
        // here is what stopped this check before it began on a PEM certificate.
        let target_der = &match maybe_pem(target_der) {
            Ok(der) => der,
            Err(e) => {
                return UriCheckReport::failed(format!("failed to parse target certificate: {e:?}"))
            }
        };
        let target = match PDVCertificate::try_from(target_der.as_slice()) {
            Ok(c) => c,
            Err(e) => {
                return UriCheckReport::failed(format!("failed to parse target certificate: {e:?}"))
            }
        };

        let mut issuer = match issuer_der {
            Some(der) => {
                let der = match maybe_pem(der) {
                    Ok(d) => d,
                    Err(e) => {
                        return UriCheckReport::failed(format!(
                            "failed to parse issuer certificate: {e:?}"
                        ))
                    }
                };
                match PDVCertificate::try_from(der.as_slice()) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        return UriCheckReport::failed(format!(
                            "failed to parse issuer certificate: {e:?}"
                        ))
                    }
                }
            }
            None => None,
        };
        let issuer_supplied = issuer.is_some();

        let mut report = UriCheckReport {
            target: CertSummary::from_cert(&target),
            ..Default::default()
        };

        // Every certificate fetched from AIA/SIA, reused to verify a CRL signature when no issuer
        // was supplied (mirrors PITTv2's running certList).
        let mut cert_list: Vec<PDVCertificate> = vec![];

        // A trust anchor is scanned for its SIA and nothing else. It has no issuer above it, so
        // AIA names nothing worth following; and its own revocation is not a question path
        // validation asks, so the CRL and freshest-CRL pointers lead somewhere no run will look.
        // Skipped rather than reported as skipped: a row saying a check was not made is noise in a
        // log meant to be scanned for problems.
        //
        // Decided from the environment rather than from a caller's argument because it is a fact
        // about the certificate's role, and two callers passing different answers for the same
        // certificate would be a defect rather than a choice.
        // ---- AIA ----------------------------------------------------------------------------
        let (ca_issuers, ocsp) = match is_ta {
            true => (vec![], vec![]),
            false => collect_aia(&target),
        };
        if !is_ta && ca_issuers.is_empty() && ocsp.is_empty() {
            report.results.push(UriCheckResult {
                uri: "<AIA URI not found>".to_string(),
                extension: UriExtension::Aia,
                status: UriStatus::WarningMissingAia,
                timing_ms: 0,
                detail: None,
            });
        }
        for uri in ca_issuers {
            let r = check_uri_certificate(
                pe,
                fetcher,
                &uri,
                &target,
                false,
                &mut issuer,
                auto_discover,
                UriExtension::Aia,
                blocklist,
                cps,
                &mut cert_list,
            )
            .await;
            report.results.push(r);
        }
        for uri in ocsp {
            let r =
                check_uri_ocsp(pe, fetcher, &uri, &target, issuer.as_ref(), blocklist, cps).await;
            report.results.push(r);
        }

        // ---- SIA ----------------------------------------------------------------------------
        // Not gated: an anchor's caRepository is exactly what this scan is for on a trust anchor.
        for uri in collect_sia(&target) {
            let r = check_uri_certificate(
                pe,
                fetcher,
                &uri,
                &target,
                true,
                &mut issuer,
                auto_discover,
                UriExtension::Sia,
                blocklist,
                cps,
                &mut cert_list,
            )
            .await;
            report.results.push(r);
        }

        // ---- CRL DP -------------------------------------------------------------------------
        let crl_dps = match is_ta {
            true => vec![],
            false => collect_crl_dps(&target, ID_CE_CRL_DISTRIBUTION_POINTS),
        };
        if crl_dps.is_empty() && !is_ta {
            report.results.push(UriCheckResult {
                uri: "<CRL DP URI not found>".to_string(),
                extension: UriExtension::CrlDp,
                status: UriStatus::WarningMissingCrlDp,
                timing_ms: 0,
                detail: None,
            });
        }
        for uri in crl_dps {
            let r = check_uri_crl(
                pe,
                fetcher,
                &uri,
                &target,
                issuer.as_ref(),
                auto_discover,
                UriExtension::CrlDp,
                blocklist,
                cps,
                &cert_list,
            )
            .await;
            report.results.push(r);
        }

        // ---- freshest CRL -------------------------------------------------------------------
        let freshest = match is_ta {
            true => vec![],
            false => collect_crl_dps(&target, ID_CE_FRESHEST_CRL),
        };
        for uri in freshest {
            let r = check_uri_crl(
                pe,
                fetcher,
                &uri,
                &target,
                issuer.as_ref(),
                auto_discover,
                UriExtension::FreshestCrl,
                blocklist,
                cps,
                &cert_list,
            )
            .await;
            report.results.push(r);
        }

        if let Some(iss) = &issuer {
            report.issuer = Some(CertSummary::from_cert(iss));
            report.issuer_auto_discovered = !issuer_supplied;
        }

        report
    }

    /// Collects http(s) URIs from AIA, split into (caIssuers, OCSP) queues.
    fn collect_aia(cert: &PDVCertificate) -> (Vec<String>, Vec<String>) {
        let mut ca_issuers = vec![];
        let mut ocsp = vec![];
        if let Ok(Some(PDVExtension::AuthorityInfoAccessSyntax(aia))) =
            cert.get_extension(&ID_PE_AUTHORITY_INFO_ACCESS)
        {
            for ad in &aia.0 {
                if let GeneralName::UniformResourceIdentifier(uri) = &ad.access_location {
                    let s = uri.to_string();
                    if !s.starts_with("http") {
                        continue;
                    }
                    if ad.access_method == ID_AD_CA_ISSUERS {
                        push_unique(&mut ca_issuers, s);
                    } else if ad.access_method == ID_AD_OCSP {
                        push_unique(&mut ocsp, s);
                    }
                }
            }
        }
        (ca_issuers, ocsp)
    }

    /// Collects http(s) caRepository URIs from SIA.
    fn collect_sia(cert: &PDVCertificate) -> Vec<String> {
        let mut uris = vec![];
        if let Ok(Some(PDVExtension::SubjectInfoAccessSyntax(sia))) =
            cert.get_extension(&ID_PE_SUBJECT_INFO_ACCESS)
        {
            for ad in &sia.0 {
                if ad.access_method != ID_AD_CA_REPOSITORY {
                    continue;
                }
                if let GeneralName::UniformResourceIdentifier(uri) = &ad.access_location {
                    let s = uri.to_string();
                    if s.starts_with("http") {
                        push_unique(&mut uris, s);
                    }
                }
            }
        }
        uris
    }

    /// Collects http(s) full-name URIs from a cRLDistributionPoints-shaped extension (CRL DP or
    /// freshestCRL, which share a structure).
    fn collect_crl_dps(cert: &PDVCertificate, oid: const_oid::ObjectIdentifier) -> Vec<String> {
        let mut uris = vec![];
        let dps = match cert.get_extension(&oid) {
            Ok(Some(PDVExtension::CrlDistributionPoints(dps))) => dps.0.clone(),
            Ok(Some(PDVExtension::FreshestCrl(dps))) => dps.0.clone(),
            _ => return uris,
        };
        for dp in &dps {
            if let Some(DistributionPointName::FullName(gns)) = &dp.distribution_point {
                for gn in gns {
                    if let GeneralName::UniformResourceIdentifier(uri) = gn {
                        let s = uri.to_string();
                        if s.starts_with("http") {
                            push_unique(&mut uris, s);
                        }
                    }
                }
            }
        }
        uris
    }

    fn push_unique(v: &mut Vec<String>, s: String) {
        if !v.contains(&s) {
            v.push(s);
        }
    }

    fn is_blocklisted(uri: &str, blocklist: &[String]) -> bool {
        blocklist.iter().any(|b| uri.contains(b.as_str()))
    }

    /// Parses fetched bytes into certificates, handling a single DER certificate, a PEM bundle, or a
    /// degenerate certs-only PKCS#7 SignedData (`.p7c`, common for SIA caRepository).
    fn parse_certs(bytes: &[u8]) -> Vec<PDVCertificate> {
        let mut out = vec![];

        if let Ok(cert) = PDVCertificate::try_from(bytes) {
            out.push(cert);
            return out;
        }

        // PEM bundle (possibly multiple CERTIFICATE blocks).
        if let Ok(text) = core::str::from_utf8(bytes) {
            if text.contains("-----BEGIN CERTIFICATE-----") {
                for block in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
                    if let Some(end) = block.find("-----END CERTIFICATE-----") {
                        let b64: String = block[..end]
                            .chars()
                            .filter(|c| !c.is_whitespace())
                            .collect();
                        if let Ok(der) = base64_decode(&b64) {
                            if let Ok(cert) = PDVCertificate::try_from(der.as_slice()) {
                                out.push(cert);
                            }
                        }
                    }
                }
                if !out.is_empty() {
                    return out;
                }
            }
        }

        // Degenerate certs-only PKCS#7 SignedData.
        if let Ok(ci) = ContentInfo::from_der(bytes) {
            if let Ok(content) = ci.content.to_der() {
                if let Ok(sd) = SignedData::from_der(&content) {
                    if let Some(certs) = sd.certificates {
                        for choice in certs.0.iter() {
                            if let Ok(der) = choice.to_der() {
                                // CertificateChoices re-encodes to the inner certificate DER for the
                                // plain Certificate variant; fall back to trying it directly.
                                if let Ok(cert) = PDVCertificate::try_from(der.as_slice()) {
                                    out.push(cert);
                                }
                            }
                        }
                    }
                }
            }
        }

        out
    }

    /// Minimal standard base64 decoder for PEM bodies (avoids pulling in a new dependency).
    fn base64_decode(s: &str) -> core::result::Result<Vec<u8>, ()> {
        fn val(c: u8) -> core::result::Result<u8, ()> {
            match c {
                b'A'..=b'Z' => Ok(c - b'A'),
                b'a'..=b'z' => Ok(c - b'a' + 26),
                b'0'..=b'9' => Ok(c - b'0' + 52),
                b'+' => Ok(62),
                b'/' => Ok(63),
                _ => Err(()),
            }
        }
        let bytes: Vec<u8> = s.bytes().filter(|&b| b != b'=').collect();
        let mut out = vec![];
        for chunk in bytes.chunks(4) {
            let mut buf = [0u8; 4];
            for (i, &b) in chunk.iter().enumerate() {
                buf[i] = val(b)?;
            }
            match chunk.len() {
                4 => {
                    out.push((buf[0] << 2) | (buf[1] >> 4));
                    out.push((buf[1] << 4) | (buf[2] >> 2));
                    out.push((buf[2] << 6) | buf[3]);
                }
                3 => {
                    out.push((buf[0] << 2) | (buf[1] >> 4));
                    out.push((buf[1] << 4) | (buf[2] >> 2));
                }
                2 => out.push((buf[0] << 2) | (buf[1] >> 4)),
                _ => return Err(()),
            }
        }
        Ok(out)
    }

    /// Returns true if `issuer`'s public key verifies `subject`'s signature.
    fn verifies(pe: &PkiEnvironment, subject: &PDVCertificate, issuer: &PDVCertificate) -> bool {
        let defer = match DeferDecodeSigned::from_der(subject.as_bytes()) {
            Ok(d) => d,
            Err(_) => return false,
        };
        let spki = issuer.decoded().tbs_certificate().subject_public_key_info();
        pe.verify_signature_message(
            pe,
            &defer.tbs_field,
            subject.decoded().signature(),
            subject.decoded().tbs_certificate().signature(),
            spki,
        )
        .is_ok()
    }

    fn any_self_signed(pe: &PkiEnvironment, certs: &[PDVCertificate]) -> bool {
        certs.iter().any(|c| crate::screens_as_self_signed(pe, c))
    }

    /// What the fetched collection turned out to be, relative to the certificate that named it.
    ///
    /// Three outcomes rather than a bool because the middle one is a real answer and not a failure:
    /// a repository serving a self-signed root at `caIssuers` is publishing something true about
    /// the PKI that is of no use for building a path.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum CertsVerdict {
        /// A fetched certificate stands in the expected relationship to the target.
        Correct,
        /// The only match was self-signed. It verifies the target's signature and carries the right
        /// key, so it is adopted as the issuer for the CRL and OCSP checks that follow -- but it
        /// cannot advance path building for anyone who does not already trust it.
        SelfSignedOnly,
        /// Nothing fetched bears the expected relationship to the target.
        Unrelated,
    }

    /// PITTv2 `CheckCerts`: does the fetched collection have the right relationship to the target?
    /// For SIA the target is the issuing CA (one fetched cert must be signed by it); for AIA the
    /// target is the subject (one fetched non-self-signed cert must sign it, which is then adopted as
    /// the issuer when auto-discovering).
    fn check_certs(
        pe: &PkiEnvironment,
        certs: &[PDVCertificate],
        target: &PDVCertificate,
        from_sia: bool,
        issuer: &mut Option<PDVCertificate>,
        auto_discover: bool,
    ) -> CertsVerdict {
        let mut self_signed_only = false;
        for (i, c) in certs.iter().enumerate() {
            if from_sia {
                if verifies(pe, c, target) {
                    return CertsVerdict::Correct;
                }
            } else {
                let self_signed = crate::screens_as_self_signed(pe, c);
                if !self_signed && verifies(pe, target, c) {
                    if issuer.is_none() && auto_discover {
                        *issuer = Some(c.clone());
                    }
                    return CertsVerdict::Correct;
                } else if i + 1 == certs.len() && self_signed && verifies(pe, target, c) {
                    // Adopted as the issuer for later CRL/OCSP checks, and reported as a warning
                    // rather than as correct data -- see `CertsVerdict::SelfSignedOnly`.
                    if issuer.is_none() && auto_discover {
                        *issuer = Some(c.clone());
                    }
                    self_signed_only = true;
                }
            }
        }
        match self_signed_only {
            true => CertsVerdict::SelfSignedOnly,
            false => CertsVerdict::Unrelated,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn check_uri_certificate<F: UriFetcher>(
        pe: &PkiEnvironment,
        fetcher: &F,
        uri: &str,
        target: &PDVCertificate,
        from_sia: bool,
        issuer: &mut Option<PDVCertificate>,
        auto_discover: bool,
        extension: UriExtension,
        blocklist: &[String],
        cps: &CertificationPathSettings,
        cert_list: &mut Vec<PDVCertificate>,
    ) -> UriCheckResult {
        if is_blocklisted(uri, blocklist) {
            return row(uri, extension, UriStatus::BlacklistedHost, 0, None);
        }

        let FetchOutcome {
            ok,
            body: bytes,
            elapsed_ms: timing_ms,
        } = fetcher.get(uri, FetchLimits::aia(cps)).await;
        let certs = parse_certs(&bytes);

        // **`SelfSignedOnly` used to land in the `IncorrectData` arm**, which made the case
        // `check_certs` documents as a warning unreachable: the `Warning` below fires only when a
        // self-signed certificate arrives *alongside* a valid issuer, never when it arrives on its
        // own. Found on `http://cacerts.digicert.com/DigiCertGlobalRootG2.crt`, which serves the
        // self-signed DigiCert Global Root G2 -- same subject and same key as the cross-certificates
        // that name it, so it verifies the target's signature and is not incorrect data. It is
        // useless data, which is what a warning is for.
        let status = match check_certs(pe, &certs, target, from_sia, issuer, auto_discover) {
            CertsVerdict::Correct => match any_self_signed(pe, &certs) {
                true => UriStatus::Warning,
                false => UriStatus::CorrectData,
            },
            CertsVerdict::SelfSignedOnly => UriStatus::Warning,
            CertsVerdict::Unrelated => match certs.is_empty() && !ok {
                true => UriStatus::NotAvailable,
                false => UriStatus::IncorrectData,
            },
        };

        let detail = Some(format!("{} certificate(s) retrieved", certs.len()));
        for c in certs {
            if !cert_list.iter().any(|e| e.as_bytes() == c.as_bytes()) {
                cert_list.push(c);
            }
        }
        row(uri, extension, status, timing_ms, detail)
    }

    async fn check_uri_ocsp<F: UriFetcher>(
        pe: &PkiEnvironment,
        fetcher: &F,
        uri: &str,
        target: &PDVCertificate,
        issuer: Option<&PDVCertificate>,
        blocklist: &[String],
        cps: &CertificationPathSettings,
    ) -> UriCheckResult {
        if is_blocklisted(uri, blocklist) {
            return row(uri, UriExtension::Ocsp, UriStatus::BlacklistedHost, 0, None);
        }

        let issuer = match issuer {
            Some(i) => i,
            None => {
                return row(
                    uri,
                    UriExtension::Ocsp,
                    UriStatus::CrlNotCheckedNoIssuerCert,
                    0,
                    Some("no issuer certificate available for OCSP".to_string()),
                )
            }
        };

        // Built, posted and processed here rather than handed to certval's `send_ocsp_request`,
        // which opens a socket of its own and exists only under `remote`. These three steps are
        // available under `revocation`, which is what lets a browser run this check through a relay.
        let request = match build_ocsp_request(target.decoded(), issuer.decoded(), None) {
            Ok(r) => r,
            Err(e) => {
                return row(
                    uri,
                    UriExtension::Ocsp,
                    UriStatus::IncorrectData,
                    0,
                    Some(format!("could not build an OCSP request: {e:?}")),
                )
            }
        };

        let FetchOutcome {
            ok,
            body,
            elapsed_ms: timing_ms,
        } = fetcher
            .post_ocsp(uri, &request, FetchLimits::ocsp(cps))
            .await;
        if !ok {
            return row(
                uri,
                UriExtension::Ocsp,
                UriStatus::NotAvailable,
                timing_ms,
                None,
            );
        }

        let mut cpr = CertificationPathResults::new();
        let processed =
            process_ocsp_response(pe, cps, &mut cpr, &body, issuer.decoded(), 0, uri, target);
        // certval reports a response that verified and says the certificate is revoked as an
        // error, which is how a revocation reaches path validation. For this check it is a correct
        // answer: the responder works, and the certificate is what is wrong.
        let (status, detail) = match processed {
            Ok(()) => (UriStatus::CorrectData, None),
            Err(Error::PathValidation(PathValidationStatus::CertificateRevoked)) => (
                UriStatus::CorrectData,
                Some("the responder reports the certificate revoked".to_string()),
            ),
            Err(e) => (UriStatus::IncorrectData, Some(format!("{e:?}"))),
        };
        row(uri, UriExtension::Ocsp, status, timing_ms, detail)
    }

    /// PITTv2 `CrlIsCompatiableWithCert` (issuer-name-scope + optional signature verification). The
    /// full issuingDistributionPoint scope validation is not reproduced here; the common no-IDP path
    /// (CRL issuer name equals the certificate's issuer name) plus signature verification against a
    /// known issuer is applied.
    fn crl_compatible(
        pe: &PkiEnvironment,
        crl: &CertificateList,
        target: &PDVCertificate,
        issuer: Option<&PDVCertificate>,
    ) -> bool {
        if !compare_names(
            &crl.tbs_cert_list.issuer,
            target.decoded().tbs_certificate().issuer(),
        ) {
            return false;
        }
        if let Some(iss) = issuer {
            let der = match crl.to_der() {
                Ok(d) => d,
                Err(_) => return false,
            };
            let defer = match DeferDecodeSigned::from_der(&der) {
                Ok(d) => d,
                Err(_) => return false,
            };
            let spki = iss.decoded().tbs_certificate().subject_public_key_info();
            return pe
                .verify_signature_message(
                    pe,
                    &defer.tbs_field,
                    &crl.signature,
                    &crl.signature_algorithm,
                    spki,
                )
                .is_ok();
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn check_uri_crl<F: UriFetcher>(
        pe: &PkiEnvironment,
        fetcher: &F,
        uri: &str,
        target: &PDVCertificate,
        issuer: Option<&PDVCertificate>,
        auto_discover: bool,
        extension: UriExtension,
        blocklist: &[String],
        cps: &CertificationPathSettings,
        cert_list: &[PDVCertificate],
    ) -> UriCheckResult {
        if is_blocklisted(uri, blocklist) {
            return row(uri, extension, UriStatus::BlacklistedHost, 0, None);
        }

        let FetchOutcome {
            ok,
            body: bytes,
            elapsed_ms: timing_ms,
        } = fetcher.get(uri, FetchLimits::crl(cps)).await;

        let crl = CertificateList::from_der(&bytes);
        let status = match crl {
            Ok(crl) => {
                let compatible = if let Some(iss) = issuer {
                    crl_compatible(pe, &crl, target, Some(iss))
                } else if !cert_list.is_empty() && auto_discover {
                    cert_list
                        .iter()
                        .any(|c| crl_compatible(pe, &crl, target, Some(c)))
                } else {
                    crl_compatible(pe, &crl, target, None)
                };
                if compatible {
                    UriStatus::CorrectData
                } else if issuer.is_some() {
                    UriStatus::IncorrectData
                } else {
                    UriStatus::CrlNotCheckedNoIssuerCert
                }
            }
            Err(_) => {
                if !ok {
                    UriStatus::NotAvailable
                } else {
                    UriStatus::IncorrectData
                }
            }
        };
        row(uri, extension, status, timing_ms, None)
    }

    fn row(
        uri: &str,
        extension: UriExtension,
        status: UriStatus,
        timing_ms: u64,
        detail: Option<String>,
    ) -> UriCheckResult {
        UriCheckResult {
            uri: uri.to_string(),
            extension,
            status,
            timing_ms,
            detail,
        }
    }
}

#[cfg(feature = "remote")]
mod remote_impl {
    use super::*;
    use std::time::Instant;

    use certval::*;
    use log::debug;

    /// The [`UriFetcher`] the command line and the desktop use: an HTTP client of its own.
    ///
    /// A browser cannot use this — it has no way to reach an arbitrary host — and supplies a fetcher
    /// backed by the relay instead. Everything above this line is common to both.
    #[derive(Debug, Default)]
    pub struct ReqwestFetcher {
        client: Option<reqwest::Client>,
    }

    impl ReqwestFetcher {
        /// Builds a fetcher. A client that will not build leaves this reporting every retrieval as
        /// unavailable, which is the same shape as a repository that cannot be reached.
        pub fn new() -> Self {
            ReqwestFetcher {
                client: reqwest::Client::builder().build().ok(),
            }
        }
    }

    impl UriFetcher for ReqwestFetcher {
        async fn get(&self, uri: &str, limits: FetchLimits) -> FetchOutcome {
            let Some(client) = &self.client else {
                return FetchOutcome::default();
            };
            let start = Instant::now();
            let (ok, body) = http_get(client, uri, limits).await;
            FetchOutcome {
                ok,
                body,
                elapsed_ms: start.elapsed().as_millis() as u64,
            }
        }

        async fn post_ocsp(&self, uri: &str, request: &[u8], limits: FetchLimits) -> FetchOutcome {
            let Some(client) = &self.client else {
                return FetchOutcome::default();
            };
            let start = Instant::now();
            let sent = client
                .post(uri)
                .header("Content-Type", "application/ocsp-request")
                .body(request.to_vec())
                .timeout(limits.timeout)
                .send()
                .await;
            let (ok, body) = match sent {
                Ok(resp) if resp.status().is_success() => {
                    match read_capped_body(resp, limits.max_bytes, uri).await {
                        Ok(b) => (true, b),
                        Err(_) => (false, vec![]),
                    }
                }
                Ok(_) => (false, vec![]),
                Err(e) => {
                    debug!("OCSP post failed for {uri}: {}", error_chain(&e));
                    (false, vec![])
                }
            };
            FetchOutcome {
                ok,
                body,
                elapsed_ms: start.elapsed().as_millis() as u64,
            }
        }
    }

    /// `e` followed by each error in its source chain. reqwest's own message stops at "error sending
    /// request"; the cause -- a failed lookup, a refused connection, a timeout -- is in the chain.
    fn error_chain(e: &dyn std::error::Error) -> String {
        let mut out = e.to_string();
        let mut source = e.source();
        while let Some(cause) = source {
            out.push_str(": ");
            out.push_str(&cause.to_string());
            source = cause.source();
        }
        out
    }

    /// Fetches raw bytes for a URI, returning (success, body). Success is false on any transport
    /// error, non-2xx status, an HTML error page, or a body over `limits.max_bytes`.
    async fn http_get(client: &reqwest::Client, uri: &str, limits: FetchLimits) -> (bool, Vec<u8>) {
        let resp = match client.get(uri).timeout(limits.timeout).send().await {
            Ok(r) => r,
            Err(e) => {
                debug!("fetch failed for {uri}: {}", error_chain(&e));
                return (false, vec![]);
            }
        };
        if !resp.status().is_success() {
            return (false, vec![]);
        }
        let is_html = resp
            .headers()
            .get("Content-Type")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.starts_with("text/html"))
            .unwrap_or(false);
        if is_html {
            return (false, vec![]);
        }
        // Logs its own failures, the cap and the transport error both.
        match read_capped_body(resp, limits.max_bytes, uri).await {
            Ok(b) => (true, b),
            Err(_) => (false, vec![]),
        }
    }

    /// Convenience entry point that builds an RFC 5280 [`PkiEnvironment`], reads the settings file
    /// at `settings`, then runs [`check_uris_in_cert`]. Both the CLI and GUI use this so neither has
    /// to construct a PKI environment itself. The settings supply the time and size limits each
    /// retrieval runs under, the same ones a validation run with that file uses; a missing path
    /// reads as all defaults. `time_of_interest` is the usual Unix-seconds value (0 disables the
    /// validity check), and wins over a time the settings state only when `time_of_interest_given`
    /// is true. Signature verification requires the `rsa`/`eddsa`/`pqc` crypto features to be
    /// enabled; without them every verification is treated as a failure.
    pub async fn check_uris_from_bytes(
        target_der: &[u8],
        issuer_der: Option<&[u8]>,
        auto_discover: bool,
        settings: &Option<String>,
        time_of_interest: u64,
        time_of_interest_given: bool,
        blocklist: &[String],
    ) -> UriCheckReport {
        let mut cps = match read_settings(settings) {
            Ok(cps) => cps,
            Err(e) => {
                return UriCheckReport::failed(format!("failed to parse settings file: {e:?}"))
            }
        };
        // Refused rather than left at the default, which is the current time: a check that silently
        // ran as of now would report what the URIs say about a moment the caller did not name.
        if let Err(msg) =
            crate::time::apply_time_of_interest(&mut cps, time_of_interest, time_of_interest_given)
        {
            return UriCheckReport::failed(msg);
        }
        let mut pe = PkiEnvironment::default();
        pe.populate_5280_pki_environment();
        let fetcher = ReqwestFetcher::new();
        check_uris_in_cert(
            &pe,
            &cps,
            &fetcher,
            target_der,
            issuer_der,
            // A single certificate checked on its own is checked whole: nothing here says it is
            // anybody's trust anchor, and a caller asking about one certificate wants every URI it
            // carries.
            UriCheckOptions {
                auto_discover,
                is_trust_anchor: false,
                blocklist,
            },
        )
        .await
    }
}

#[cfg(all(test, feature = "revocation", feature = "rsa"))]
mod tests {
    //! The OCSP row of the check, against a response captured from ocsp.disa.mil on 2026-12-09
    //! for a DoD device certificate revoked on 2026-06-26. The response also answers for two other
    //! certificates, both good, so the row depends on the entry for this one.

    use super::*;
    use certval::{CertificationPathSettings, PkiEnvironment, TimeOfInterest};

    const DIR: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../certval/tests/examples/ocsp_revoked"
    );
    /// 2026-12-10T00:00:00Z: after the response was produced, before its nextUpdate (2026-12-16).
    const TIME_OF_INTEREST: u64 = 1_796_860_800;

    fn read(name: &str) -> Vec<u8> {
        std::fs::read(format!("{DIR}/{name}")).unwrap()
    }

    /// Answers every OCSP request with `response` and every retrieval with nothing, so the rows
    /// other than the OCSP one report the repository unreachable and fetch nothing.
    struct CannedOcsp {
        response: Vec<u8>,
    }

    impl UriFetcher for CannedOcsp {
        async fn get(&self, _uri: &str, _limits: FetchLimits) -> FetchOutcome {
            FetchOutcome {
                ok: false,
                body: vec![],
                elapsed_ms: 0,
            }
        }

        async fn post_ocsp(
            &self,
            _uri: &str,
            _request: &[u8],
            _limits: FetchLimits,
        ) -> FetchOutcome {
            FetchOutcome {
                ok: true,
                body: self.response.clone(),
                elapsed_ms: 0,
            }
        }
    }

    /// The OCSP row of a check of the revoked device certificate, its issuer supplied, with
    /// `response` as the responder's answer.
    fn ocsp_row(response: Vec<u8>) -> UriCheckResult {
        let mut pe = PkiEnvironment::new();
        pe.populate_5280_pki_environment();
        let mut cps = CertificationPathSettings::new();
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(TIME_OF_INTEREST).unwrap());
        let target = read("revoked-device.der");
        let issuer = read("DOD_DERILITY_CA-5.der");
        let report = tokio_test::block_on(check_uris_in_cert(
            &pe,
            &cps,
            &CannedOcsp { response },
            &target,
            Some(&issuer),
            UriCheckOptions {
                auto_discover: false,
                is_trust_anchor: false,
                blocklist: &[],
            },
        ));
        report
            .results
            .into_iter()
            .find(|r| r.extension == UriExtension::Ocsp)
            .expect("the device certificate names an OCSP responder")
    }

    /// A responder that answers "revoked" is working: the row is correct data, and its detail says
    /// what the answer was.
    #[test]
    fn a_revoked_answer_is_correct_data() {
        let row = ocsp_row(read("revoked-device-ocsp-response.der"));
        assert_eq!(UriStatus::CorrectData, row.status, "{row:?}");
        assert!(
            row.detail.as_deref().is_some_and(|d| d.contains("revoked")),
            "{row:?}"
        );
    }

    /// The same response with one byte of its signature changed does not verify, so the row is
    /// incorrect data. Shows that the row above reflects a response certval accepted, not any bytes
    /// at all.
    #[test]
    fn a_response_whose_signature_does_not_verify_is_incorrect_data() {
        use certval::ocsp::{BasicOcspResponse, OcspResponse};
        use der::asn1::{BitString, OctetString};
        use der::Decode;

        let mut response =
            OcspResponse::from_der(&read("revoked-device-ocsp-response.der")).unwrap();
        let bytes = response.response_bytes.as_mut().unwrap();
        let mut basic = BasicOcspResponse::from_der(bytes.response.as_bytes()).unwrap();
        let mut signature = basic.signature.raw_bytes().to_vec();
        signature[0] ^= 0x01;
        basic.signature = BitString::from_bytes(&signature).unwrap();
        bytes.response = OctetString::new(basic.to_der().unwrap()).unwrap();

        let row = ocsp_row(response.to_der().unwrap());
        assert_eq!(UriStatus::IncorrectData, row.status, "{row:?}");
    }
}
