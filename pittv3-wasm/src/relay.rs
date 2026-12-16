//! Retrieval through the service's relay, and the tier that decides whether any of it happens.
//!
//! A browser cannot reach a PKI repository itself: it has no sockets, and a cross-origin read of a
//! CRL or an OCSP responder is refused by the same-origin policy no matter how the request is
//! framed. The service that serves this application will make those requests on its behalf
//! (`POST api/fetch`), under the network policy and budgets that live there.
//!
//! What that buys is the asynchronous middle of a retrieving run. The harvesting and folding either
//! side of it are synchronous and shared with every other frontend — see
//! [`pittv3_gui_lib::retrieval`] — so a certificate validated here and the same certificate
//! validated on the server go through the same code and cannot disagree.
//!
//! Nothing here decides *whether* to retrieve. That is [`Tier`], which follows the deployment by
//! default and the user whenever they say otherwise.

use core::time::Duration;

use certval::{CertFile, CertSource, CertVector, CertificateFetcher, PkiEnvironment};
use pittv3_gui_lib::retrieval::{
    add_crl, candidate_certificates_in, harvest_chase_uris, insert_status_response,
    MemoryCrlSource, OcspRequestItem, OcspResponses,
};
use pittv3_gui_lib::validate::ResultLine;
use pittv3_lib::uri_check::{FetchLimits, FetchOutcome, UriFetcher};
use web_time::Instant;
// Only the browser build exchanges anything with the relay; the host build has no relay to reach,
// so the wire types and their derives are compiled only there.
#[cfg(target_family = "wasm")]
use serde::{Deserialize, Serialize};

/// Most end entity certificates the page will hold.
///
/// Two things are bounded here and they answer to different pressures. This one bounds the page:
/// what it holds in memory and validates on the browser's single thread. It is enforced when a
/// certificate is added, so it fails at the door, with a count, rather than partway through a run.
///
/// A folder of 489 measured 4.8 seconds of validation, so this is above real use rather than
/// against it.
pub const MAX_END_ENTITIES: usize = 500;

/// How much retrieval one Validate click may do.
///
/// A certificate naming a subject information access URI that serves a bundle of further
/// certificates, each naming more, turns one click into an unbounded amount of fetching. The
/// service enforces its own budgets and would stop it eventually; this stops it here, where the
/// person waiting for the answer is.
///
/// **Sized so a legal upload can finish.** The worst case is one retrieval per certificate that
/// needs a status -- the end entities plus the intermediates above them, which deduplicate across
/// paths -- so a quarter again over [`MAX_END_ENTITIES`] covers a pool entirely made of
/// certificates nothing has been retrieved for yet. Most runs cost a fraction of it: a status
/// already in the cache is not asked for again, one CRL settles every certificate beneath its
/// issuer, and the run skips CRL retrieval outright when OCSP settled everything. Measured against
/// the same 489: 38 retrievals.
///
/// It is a ceiling rather than an allowance. Nothing is spent unless a fetch happens, and the
/// number is chosen to not be reached rather than to be right -- what a run will cost cannot be
/// predicted from what it holds.
const MAX_FETCHES: usize = MAX_END_ENTITIES + MAX_END_ENTITIES / 4;

/// The retrieval budget has to cover the end entity limit: a pool filled to the cap, none of it
/// already answered for, must not run out of fetches partway. Checked here rather than in a test
/// because the two numbers live for different reasons -- one bounds the page, one bounds what the
/// service is asked to fetch -- and a build that cannot satisfy both should not produce an
/// application that discovers it at run time.
const _: () = assert!(
    MAX_FETCHES > MAX_END_ENTITIES,
    "the retrieval budget must cover a full end entity pool"
);

/// Total retrieved bytes one Validate click may accept.
///
/// Driven by CRLs, which vary by three orders of magnitude -- a web PKI CRL runs to kilobytes
/// where `DODEMAILCA_63.crl` is 9.5 MB and one DoD distribution point measured 30.2 MB. A run
/// needing twelve of the large ones measured 48.9 MB, so this holds that with room.
const MAX_BYTES: usize = 128 * 1024 * 1024;

/// How many times the chase may harvest, retrieve and re-harvest before giving up. Each round can
/// only reach one certificate further from the target, so a small number covers real hierarchies;
/// the loop usually stops earlier by finding nothing new.
const MAX_ROUNDS: usize = 4;

/// Where the relay lives, relative to this application, which the service serves from its own root.
/// Only the browser build calls it; the host build has no relay to reach.
#[cfg(target_family = "wasm")]
const FETCH_URL: &str = "api/fetch";

/// Where the service takes a host's certificates, relative to this application.
#[cfg(target_family = "wasm")]
const TLS_URL: &str = "api/tls";

/// Which of PITTv3's tiers a run uses, i.e., what the browser is permitted to do about material it
/// does not hold.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Tier {
    /// Everything happens in the page. Nothing is retrieved, so a path can only be built from the
    /// selected store and what has been uploaded, and revocation status can only come from
    /// revocation data supplied the same way. This is what this application has always done, and
    /// it is the only tier available when no service is serving it.
    ///
    /// It is this enum's default because it is the only tier that is always correct: a run has to
    /// have somewhere to start before the health request has said whether a relay exists. Which
    /// tier a *served* application settles on is a separate question, answered in `main.rs` when
    /// that request comes back, and the answer there is [`Tier::Relayed`].
    #[default]
    Local,
    /// Path building and revocation checking may retrieve, through the service's relay. The
    /// certificates being validated stay in the page; the URIs they name do not.
    ///
    /// The default wherever a service answers `api/health`: a deployment that runs one is a
    /// deployment that means to retrieve, and the alternative is a first run that reports missing
    /// issuers and undetermined revocation status for want of a switch nobody was told to flip.
    Relayed,
}

impl Tier {
    /// Name for the selector.
    pub fn label(&self) -> &'static str {
        match self {
            Tier::Local => "In this browser only",
            Tier::Relayed => "Retrieve through the service",
        }
    }

    /// What choosing this tier means for what leaves the page, which is the part worth stating
    /// plainly rather than leaving to be inferred from a label.
    pub fn hint(&self) -> &'static str {
        match self {
            Tier::Local => {
                "Nothing leaves this page. Paths are built from the selected store and your uploads, \
                 and revocation status is reported as undetermined unless the data is already at hand."
            }
            Tier::Relayed => {
                "The service retrieves on this page's behalf, so it sees the URIs the certificates \
                 name and, for OCSP, a request identifying the certificate being checked. The \
                 certificates themselves stay in this page."
            }
        }
    }

    /// Whether this tier can retrieve, which is the whole of what it changes about a run.
    pub fn retrieves(&self) -> bool {
        matches!(self, Tier::Relayed)
    }
}

/// Why a relay request did not produce an artifact.
///
/// Two cases rather than a string, because they call for opposite behaviour. An ordinary failure
/// is about one URI and the next one is still worth trying; a refusal for rate limiting is about
/// this client, so every retrieval after it would be refused too. Telling them apart is what stops
/// a limited run from spending its whole allowance being told to stop.
#[derive(Clone, Debug)]
pub enum RelayError {
    /// The service refused because this client is over one of its limits. `retry_after` is what
    /// the `Retry-After` header said, in seconds, when it said anything.
    ///
    /// Constructed only in the browser build, which is the only one that reaches a relay at all;
    /// the host build's `relay_request` is a stub that refuses before making a request, so there
    /// is nothing there to be rate limited and the variant reads as dead code.
    #[cfg_attr(not(target_family = "wasm"), allow(dead_code))]
    RateLimited {
        /// Seconds until the limit resets, from `Retry-After`.
        retry_after: Option<u64>,
        /// What the service said, which names the limit that was reached.
        message: String,
    },
    /// Anything else: a policy refusal, an unreachable repository, a malformed answer.
    Failed(String),
}

impl core::fmt::Display for RelayError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RelayError::RateLimited { message, .. } => write!(f, "{message}"),
            RelayError::Failed(message) => write!(f, "{message}"),
        }
    }
}

impl RelayError {
    /// Shorthand for the ordinary case, which is most of them.
    fn failed(message: impl Into<String>) -> Self {
        RelayError::Failed(message.into())
    }
}

/// The one line a run says when the service starts refusing it.
///
/// Written once and used by every phase so the wording cannot drift, and worded as a statement
/// about the client rather than about a URI: rendered beside "could not retrieve http://...", a
/// rate limit reads as a broken repository, which sends someone to debug the wrong thing.
fn rate_limit_note(retry_after: Option<u64>) -> String {
    match retry_after {
        Some(seconds) => format!(
            "Rate limited by the service: it stopped answering this browser and retrieval ended. \
             Try again in {seconds} second(s)."
        ),
        None => {
            "Rate limited by the service: it stopped answering this browser and retrieval ended."
                .to_string()
        }
    }
}

/// What one Validate click has left to spend on retrieval.
pub struct FetchBudget {
    fetches: usize,
    bytes: usize,
    /// Set once the service refuses this client for rate limiting, with whatever `Retry-After`
    /// said. A run does not recover from it: the window that has to pass is longer than a click,
    /// and every further request would be refused, so the remaining work is abandoned instead of
    /// attempted. That is the same thing an exhausted budget means, which is why it lives here.
    rate_limited: Option<Option<u64>>,
}

impl Default for FetchBudget {
    fn default() -> Self {
        FetchBudget {
            fetches: MAX_FETCHES,
            bytes: MAX_BYTES,
            rate_limited: None,
        }
    }
}

impl FetchBudget {
    /// Returns a fresh budget for a run.
    pub fn new() -> Self {
        FetchBudget::default()
    }

    /// Returns a full budget for the next phase of the same run, keeping a refusal this one met:
    /// the window the service asked for outlasts a click, so every request the next phase made
    /// would be refused too.
    pub fn next_phase(&self) -> Self {
        FetchBudget {
            rate_limited: self.rate_limited,
            ..FetchBudget::default()
        }
    }

    /// Reports whether another retrieval is permitted.
    fn available(&self) -> bool {
        self.rate_limited.is_none() && self.fetches > 0 && self.bytes > 0
    }

    /// Records that the service refused this client, so every later phase of the run stops too.
    fn rate_limited(&mut self, retry_after: Option<u64>) {
        self.rate_limited = Some(retry_after);
    }

    /// Whether this run stopped retrieving before it was finished, by either bound.
    ///
    /// Both are rate limits -- the one a run imposes on itself and the one the service imposes on
    /// it -- and the difference does not matter to a certificate nothing was asked about. What it
    /// changes is whether a position reported as undetermined is a fact about the repository or a
    /// fact about the run, which is the distinction the report cannot draw for itself.
    pub fn stopped_early(&self) -> bool {
        !self.available()
    }

    /// Why retrieval stopped, for the note a phase writes when it finds it cannot proceed.
    ///
    /// A spent budget and a refusal are both "no more retrieving", and a person reading the results
    /// needs to know which: one says the run was bigger than a click is allowed to be, the other
    /// says to come back later.
    fn stop_reason(&self) -> String {
        match self.rate_limited {
            Some(retry_after) => rate_limit_note(retry_after),
            // Worded to match the badge, which says "rate limited" for either bound. A reader who
            // sees that badge and searches the notes for the word has to find the line that
            // explains it, and this is the one that does -- there is no wait to state, because the
            // budget is this run's own and the next run starts with a fresh one.
            None => "Rate limited by this run's own retrieval budget, which is spent. \
                     Validating again starts with a fresh one."
                .to_string(),
        }
    }

    /// Records a completed retrieval.
    fn spend(&mut self, bytes: usize) {
        self.fetches = self.fetches.saturating_sub(1);
        self.spend_bytes(bytes);
    }

    /// Records the bytes a retrieval moved, for a caller that has already charged the retrieval.
    ///
    /// A request and its response are two amounts of one fetch, and the allowance
    /// [`RelayFetcher::for_certificates`] promises is counted in fetches, so charging the fetch
    /// again when the bytes arrive would halve it.
    fn spend_bytes(&mut self, bytes: usize) {
        self.bytes = self.bytes.saturating_sub(bytes);
    }
}

/// A relay request. A CRL or a certificate is a bare `GET`, so those fields are omitted and the
/// service applies its own defaults; an OCSP request is a `POST` carrying the DER request and the
/// content type a responder expects.
#[cfg(target_family = "wasm")]
#[derive(Serialize)]
struct FetchRequestBody<'a> {
    uri: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_type: Option<&'a str>,
    /// How long this retrieval may take, from the path settings this run is using. The service
    /// takes the smaller of this and its own budget, so a settings form cannot widen a
    /// deployment's allowance -- it can only ask for less of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_secs: Option<u64>,
}

/// What the relay retrieved. The body is base64 because the exchange is JSON.
#[cfg(target_family = "wasm")]
#[derive(Deserialize)]
struct FetchResponseBody {
    status: u16,
    #[serde(default)]
    final_uri: String,
    body: String,
}

/// What a host presented during a handshake the service made on this page's behalf.
///
/// A browser cannot obtain this for itself: it holds the certificate of every site it talks to and
/// exposes none of them, and it cannot open a socket to ask. So the certificate someone actually
/// wants to look at — the one their bank, or their agency, or a host that just started failing
/// serves — is the one certificate this application could not be given, until the service made the
/// handshake instead.
pub struct Presented {
    /// Host the handshake was made with.
    pub host: String,
    /// Port connected to.
    pub port: u16,
    /// Protocol version negotiated, when the service reported one.
    pub protocol: Option<String>,
    /// Certificates the host sent, in the order it sent them.
    pub certificates: Vec<Vec<u8>>,
    /// OCSP response the host stapled, if it stapled one.
    pub stapled_ocsp: Option<Vec<u8>>,
}

/// The wire form of what the service answers with. Separate from [`Presented`] because the bytes
/// travel as base64 and nothing above this module should have to know that.
#[cfg(target_family = "wasm")]
#[derive(Deserialize)]
struct PeekResponseBody {
    host: String,
    port: u16,
    #[serde(default)]
    protocol: Option<String>,
    certificates: Vec<String>,
    #[serde(default)]
    stapled_ocsp: Option<String>,
}

/// The request, which is the address bar contents of the site being asked about. The service
/// supplies the scheme when there is none.
#[cfg(target_family = "wasm")]
#[derive(Serialize)]
struct PeekRequestBody<'a> {
    uri: &'a str,
}

/// Asks the service what certificates `uri` presents.
#[cfg(target_family = "wasm")]
pub async fn relay_peek(uri: &str) -> Result<Presented, String> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let request = serde_json::to_string(&PeekRequestBody { uri })
        .map_err(|e| format!("could not encode the request: {e}"))?;
    let response = gloo_net::http::Request::post(TLS_URL)
        .header("Content-Type", "application/json")
        .body(request)
        .map_err(|e| e.to_string())?
        .send()
        .await
        .map_err(|e| e.to_string())?;

    let bytes = response.binary().await.map_err(|e| e.to_string())?;
    // As with a retrieval, a refusal carries the rule it ran into, and that message is the whole
    // value of the answer -- "refused by policy: port not permitted: 8443" is actionable in a way
    // that a status code is not.
    if !response.ok() {
        let message = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str().map(str::to_string)))
            .unwrap_or_else(|| format!("HTTP {}", response.status()));
        return Err(message);
    }

    let decoded: PeekResponseBody =
        serde_json::from_slice(&bytes).map_err(|e| format!("unexpected answer: {e}"))?;
    let mut certificates = vec![];
    for encoded in &decoded.certificates {
        let der = STANDARD
            .decode(encoded.as_bytes())
            .map_err(|e| format!("a certificate was not valid base64: {e}"))?;
        certificates.push(der);
    }
    let stapled_ocsp = match &decoded.stapled_ocsp {
        Some(encoded) => Some(
            STANDARD
                .decode(encoded.as_bytes())
                .map_err(|e| format!("the stapled response was not valid base64: {e}"))?,
        ),
        None => None,
    };
    Ok(Presented {
        host: decoded.host,
        port: decoded.port,
        protocol: decoded.protocol,
        certificates,
        stapled_ocsp,
    })
}

/// Host builds have no service to ask, the same as every other exchange in this module.
#[cfg(not(target_family = "wasm"))]
pub async fn relay_peek(_uri: &str) -> Result<Presented, String> {
    Err("retrieval is only available in the browser build".to_string())
}

/// One retrieval's outcome.
pub struct Retrieved {
    /// Status the repository answered with, reported rather than translated: a 404 on an authority
    /// information access URI says the certificate is wrong, which is not the relay's failure.
    pub status: u16,
    /// URI the answer came from, which differs from the request when a redirect was followed.
    pub final_uri: String,
    /// Retrieved bytes.
    pub body: Vec<u8>,
}

/// Retrieves one URI through the relay, within `timeout` when one is stated.
pub async fn relay_fetch(uri: &str, timeout: Option<Duration>) -> Result<Retrieved, RelayError> {
    relay_request(uri, None, timeout).await
}

/// Sends one OCSP request through the relay and returns what the responder answered.
pub async fn relay_ocsp(
    uri: &str,
    request: &[u8],
    timeout: Option<Duration>,
) -> Result<Retrieved, RelayError> {
    relay_request(uri, Some(request), timeout).await
}

/// Makes one relay request: a `GET` when there is no body, a `POST` of an OCSP request when there
/// is. Everything else about the exchange is the same, which is why they share this.
#[cfg(target_family = "wasm")]
async fn relay_request(
    uri: &str,
    ocsp_request: Option<&[u8]>,
    timeout: Option<Duration>,
) -> Result<Retrieved, RelayError> {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let body = FetchRequestBody {
        uri,
        method: ocsp_request.map(|_| "POST"),
        body: ocsp_request.map(|r| STANDARD.encode(r)),
        content_type: ocsp_request.map(|_| "application/ocsp-request"),
        timeout_secs: timeout.map(|t| t.as_secs()),
    };
    let request = serde_json::to_string(&body)
        .map_err(|e| RelayError::failed(format!("could not encode the request: {e}")))?;
    let response = gloo_net::http::Request::post(FETCH_URL)
        .header("Content-Type", "application/json")
        .body(request)
        .map_err(|e| RelayError::failed(e.to_string()))?
        .send()
        .await
        .map_err(|e| RelayError::failed(e.to_string()))?;

    // Read before the body, because the body is consumed by reading it.
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.trim().parse::<u64>().ok());
    let status = response.status();

    let bytes = response
        .binary()
        .await
        .map_err(|e| RelayError::failed(e.to_string()))?;
    // A refusal carries a JSON error body rather than a retrieval, and the message in it is the
    // useful part -- it says which rule the URI ran into.
    if !(200..300).contains(&status) {
        let message = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str().map(str::to_string)))
            .unwrap_or_else(|| format!("HTTP {status}"));
        // 429 is about this client rather than this URI, so it is carried as its own case: every
        // retrieval after it would be refused the same way, and the callers stop instead of
        // spending the rest of the run learning that one at a time.
        return match status {
            429 => Err(RelayError::RateLimited {
                retry_after,
                message,
            }),
            _ => Err(RelayError::Failed(message)),
        };
    }

    let decoded: FetchResponseBody = serde_json::from_slice(&bytes)
        .map_err(|e| RelayError::failed(format!("unexpected relay answer: {e}")))?;
    let body = STANDARD
        .decode(decoded.body.as_bytes())
        .map_err(|e| RelayError::failed(format!("relay answer was not valid base64: {e}")))?;
    Ok(Retrieved {
        status: decoded.status,
        final_uri: decoded.final_uri,
        body,
    })
}

/// Host builds (`cargo check`/`cargo test`) do not run in a browser and have no relay to call; the
/// application itself only ever executes as wasm.
#[cfg(not(target_family = "wasm"))]
async fn relay_request(
    _uri: &str,
    _ocsp_request: Option<&[u8]>,
    _timeout: Option<Duration>,
) -> Result<Retrieved, RelayError> {
    Err(RelayError::failed(
        "retrieval is only available in the browser build",
    ))
}

fn info(text: String) -> ResultLine {
    ResultLine {
        class: "info",
        text,
    }
}

fn err(text: String) -> ResultLine {
    ResultLine { class: "err", text }
}

/// A note when the artifact came from somewhere other than the URI the certificate named. Worth
/// reporting rather than absorbing: a repository that redirects is a fact about that PKI, and it is
/// the redirected-to host the relay's policy actually judged.
fn redirect_note(requested: &str, response: &Retrieved) -> Option<ResultLine> {
    if response.final_uri.is_empty() || response.final_uri == requested {
        return None;
    }
    // A bare authority redirecting to itself with a path of "/" is the same resource, and saying so
    // is noise: an OCSP responder named without a path does this on every request, which buried the
    // two notes that mattered under four that did not. Anything else -- a different host, a
    // different path, a different scheme -- is still reported, because that is the fact about the
    // PKI worth knowing and it is the redirected-to host the policy actually judged.
    if response.final_uri.trim_end_matches('/') == requested.trim_end_matches('/') {
        return None;
    }
    Some(info(format!(
        "{requested} redirected to {}",
        response.final_uri
    )))
}

/// Retrieves one URI expected to serve certificates, charging `budget` and writing what it has to
/// say to `notes`, and returns the certificates it served.
///
/// `None` means the service refused this client for rate limiting: the budget records it and every
/// later retrieval in the run will stop on it, so the caller stops too. Any other failure is a note
/// and an empty list, since one broken URI should not end a run other URIs may yet complete.
async fn retrieve_certificates(
    uri: &str,
    budget: &mut FetchBudget,
    timeout: Option<Duration>,
    notes: &mut Vec<ResultLine>,
) -> Option<Vec<Vec<u8>>> {
    match relay_fetch(uri, timeout).await {
        Ok(response) => {
            budget.spend(response.body.len());
            notes.extend(redirect_note(uri, &response));
            if response.status != 200 {
                notes.push(err(format!(
                    "{uri} answered with status {}",
                    response.status
                )));
                return Some(vec![]);
            }
            let certs = candidate_certificates_in(&response.body);
            if certs.is_empty() {
                notes.push(err(format!("{uri} served no certificate")));
            }
            Some(certs)
        }
        Err(RelayError::RateLimited { retry_after, .. }) => {
            budget.rate_limited(retry_after);
            notes.push(err(rate_limit_note(retry_after)));
            None
        }
        Err(e) => {
            budget.spend(0);
            notes.push(err(format!("Could not retrieve {uri}: {e}")));
            Some(vec![])
        }
    }
}

/// Chases the authority and subject information access URIs named by `seeds` and whatever they
/// lead to, returning the certificates retrieved and what the attempt has to say about itself.
///
/// The loop is: harvest URIs from everything in hand, retrieve each one not already retrieved, fold
/// the certificates in, harvest again. It stops when a round adds nothing new — a round that
/// retrieved only certificates already held cannot produce a URI the next round has not seen — or
/// when the budget or the round limit is reached.
///
/// A URI that fails is a note and not an error: one broken distribution point should not decide the
/// outcome of a run that other URIs may yet complete.
pub async fn chase_certificates(
    seeds: &[(String, Vec<u8>)],
    budget: &mut FetchBudget,
    timeout: Option<Duration>,
) -> (Vec<(String, Vec<u8>)>, Vec<ResultLine>) {
    let mut notes = vec![];
    let mut found: Vec<(String, Vec<u8>)> = vec![];
    let mut retrieved: Vec<String> = vec![];

    for _round in 0..MAX_ROUNDS {
        let mut pool = seeds.to_vec();
        pool.extend(found.iter().cloned());
        let uris: Vec<String> = harvest_chase_uris(&pool)
            .into_iter()
            .filter(|u| !retrieved.contains(u))
            .collect();
        if uris.is_empty() {
            break;
        }

        let before = found.len();
        for uri in uris {
            if !budget.available() {
                notes.push(err(format!(
                    "Stopped retrieving certificates: {}",
                    budget.stop_reason()
                )));
                return (found, notes);
            }
            retrieved.push(uri.clone());

            let Some(certs) = retrieve_certificates(&uri, budget, timeout, &mut notes).await else {
                return (found, notes);
            };
            for (index, der) in certs.into_iter().enumerate() {
                let known = seeds.iter().chain(found.iter()).any(|(_, b)| *b == der);
                if !known {
                    found.push((format!("{uri}#{index}"), der));
                }
            }
        }

        if found.len() == before {
            break;
        }
    }

    if !found.is_empty() {
        notes.push(info(format!(
            "Retrieved {} certificate(s) by following AIA and SIA URIs",
            found.len()
        )));
    }
    (found, notes)
}

/// Retrieves each CRL distribution point in `uris` into `sink`, returning how many CRLs it holds as
/// a result.
///
/// The sink is shared with the prepared environment, so a CRL added here is consulted by the next
/// validation without anything being rebuilt.
pub async fn retrieve_crls(
    uris: &[String],
    sink: &MemoryCrlSource,
    budget: &mut FetchBudget,
    timeout: Option<Duration>,
) -> (usize, Vec<ResultLine>) {
    let mut notes = vec![];
    let mut added = 0;

    for uri in uris {
        if !budget.available() {
            notes.push(err(format!(
                "Stopped retrieving CRLs: {}",
                budget.stop_reason()
            )));
            break;
        }
        match relay_fetch(uri, timeout).await {
            Ok(response) => {
                budget.spend(response.body.len());
                notes.extend(redirect_note(uri, &response));
                if response.status != 200 {
                    notes.push(err(format!(
                        "{uri} answered with status {}",
                        response.status
                    )));
                    continue;
                }
                match add_crl(sink, &response.body) {
                    true => added += 1,
                    false => notes.push(err(format!("{uri} did not serve a CRL"))),
                }
            }
            Err(RelayError::RateLimited { retry_after, .. }) => {
                budget.rate_limited(retry_after);
                notes.push(err(rate_limit_note(retry_after)));
                break;
            }
            Err(e) => {
                budget.spend(0);
                notes.push(err(format!("Could not retrieve {uri}: {e}")));
            }
        }
    }

    if added > 0 {
        notes.push(info(format!("Retrieved {added} CRL(s)")));
    }
    (added, notes)
}

/// Sends each OCSP request in `items` and puts what comes back into `sink`, returning how many
/// responses were obtained.
///
/// An item whose answer is already held is skipped. That is what makes a certificate naming several
/// responders cost one request rather than several: the first that answers settles it, and the rest
/// are failover that never has to happen.
///
/// The bytes are stored without being examined. Whether a response actually answers the question is
/// for certval's `process_ocsp_response` to decide during validation, with the path and the settings
/// in hand — deciding it here would be a second, weaker implementation of the same judgment.
pub async fn retrieve_ocsp(
    items: &[OcspRequestItem],
    sink: &OcspResponses,
    budget: &mut FetchBudget,
    timeout: Option<Duration>,
) -> (usize, Vec<ResultLine>) {
    let mut notes = vec![];
    let mut added = 0;

    for item in items {
        if sink.contains(&item.key) {
            continue;
        }
        if !budget.available() {
            notes.push(err(format!(
                "Stopped sending OCSP requests: {}",
                budget.stop_reason()
            )));
            break;
        }
        match relay_ocsp(&item.uri, &item.request, timeout).await {
            Ok(response) => {
                budget.spend(response.body.len());
                notes.extend(redirect_note(&item.uri, &response));
                if response.status != 200 {
                    notes.push(err(format!(
                        "{} answered with status {}",
                        item.uri, response.status
                    )));
                    continue;
                }
                match insert_status_response(sink, &item.key, response.body) {
                    Ok(()) => added += 1,
                    // The responder answered, but with a refusal rather than a status. Saying so
                    // and moving on leaves the certificate's next responder free to be asked.
                    Err(why) => notes.push(err(format!("{}: {why}", item.uri))),
                }
            }
            Err(RelayError::RateLimited { retry_after, .. }) => {
                budget.rate_limited(retry_after);
                notes.push(err(rate_limit_note(retry_after)));
                break;
            }
            Err(e) => {
                budget.spend(0);
                notes.push(err(format!("Could not reach {}: {e}", item.uri)));
            }
        }
    }

    if added > 0 {
        notes.push(info(format!("Retrieved {added} OCSP response(s)")));
    }
    (added, notes)
}

/// certval's [`CertificateFetcher`] over the relay, for a [`BuildAndValidate`] run in the browser.
///
/// One per Validate click, spending a [`FetchBudget`] of its own: revocation retrieval gets a fresh
/// one afterwards (see [`FetchBudget::next_phase`]), so a chase that follows every URI it is led to
/// cannot leave the paths it found without revocation data. Remembers every URI it has fetched, because certval forgets them between runs and a
/// click is a run per target. Once the budget is spent or the service refuses this client, it says
/// so once and adds nothing more, which ends the run: certval stops when a fetch adds nothing.
///
/// A certificate the pool already holds is not added again, so an AIA URI that serves an
/// intermediate the store already carries costs a fetch and grows nothing.
///
/// [`BuildAndValidate`]: certval::BuildAndValidate
pub struct RelayCertificateFetcher<'a> {
    budget: &'a mut FetchBudget,
    timeout: Option<Duration>,
    fetched: Vec<String>,
    stopped: bool,
    added: usize,
    notes: Vec<ResultLine>,
}

impl<'a> RelayCertificateFetcher<'a> {
    /// A fetcher spending `budget`, with each retrieval allowed `timeout` when one is stated.
    pub fn new(budget: &'a mut FetchBudget, timeout: Option<Duration>) -> Self {
        RelayCertificateFetcher {
            budget,
            timeout,
            fetched: vec![],
            stopped: false,
            added: 0,
            notes: vec![],
        }
    }

    /// What the fetching had to say, ending with how many certificates it added, for the run's
    /// notes.
    pub fn into_notes(mut self) -> Vec<ResultLine> {
        if self.added > 0 {
            self.notes.push(info(format!(
                "Retrieved {} certificate(s) by following AIA and SIA URIs",
                self.added
            )));
        }
        self.notes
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
            if !self.budget.available() {
                self.notes.push(err(format!(
                    "Stopped retrieving certificates: {}",
                    self.budget.stop_reason()
                )));
                self.stopped = true;
                break;
            }
            self.fetched.push(uri.clone());

            let Some(certs) =
                retrieve_certificates(uri, self.budget, self.timeout, &mut self.notes).await
            else {
                self.stopped = true;
                break;
            };
            for (index, der) in certs.into_iter().enumerate() {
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

/// The [`UriFetcher`] the browser uses: every retrieval goes through the relay.
///
/// This is the whole of what the URI checker needed from a browser. The relay already moves exactly
/// these two shapes for revocation retrieval -- a bare `GET` for a certificate bundle or a CRL, and
/// a `POST` of a DER OCSP request -- so the checker reaches repositories a page cannot reach itself
/// without the service growing an endpoint for it.
///
/// A budget is held here rather than by the checker because it is the retrieving that has to be
/// bounded: a certificate naming a subject information access URI that serves a bundle naming more
/// turns one check into an unbounded amount of fetching. Exhaustion reports each further URI as
/// unavailable rather than erroring, which is how the results grid already renders a repository that
/// could not be reached.
pub struct RelayFetcher {
    budget: core::cell::RefCell<FetchBudget>,
}

impl RelayFetcher {
    /// A fetcher with a budget of its own for one check.
    pub fn new() -> Self {
        RelayFetcher {
            budget: core::cell::RefCell::new(FetchBudget::new()),
        }
    }

    /// A fetcher for checking `certificates` of them, carrying that many single-check budgets.
    ///
    /// **One fetcher reused across a bulk check spends a single certificate's allowance on all of
    /// them.** That is what happened when the URI checks were first run over a whole validation:
    /// the first paths' certificates checked cleanly, the budget ran out partway, and every later
    /// retrieval returned an empty body -- reported as `URI_NOT_AVAILABLE`, or as
    /// `URI_INCORRECT_DATA` where an unusable OCSP response read as one that did not correspond to
    /// its certificate. Two certificates were flagged that check perfectly when given a budget of
    /// their own.
    ///
    /// Scaling linearly rather than lifting the cap: each certificate gets exactly the allowance a
    /// single check promises it, and a run still has a ceiling known before it starts.
    pub fn for_certificates(certificates: usize) -> Self {
        let n = certificates.max(1);
        RelayFetcher {
            budget: core::cell::RefCell::new(FetchBudget {
                fetches: MAX_FETCHES.saturating_mul(n),
                bytes: MAX_BYTES.saturating_mul(n),
                rate_limited: None,
            }),
        }
    }

    /// Records that the service refused this client, so the rest of a bulk check stops asking.
    ///
    /// A URI check makes one request per URI across every certificate in a run, so a limit reached
    /// partway would otherwise be reached again once per remaining URI -- each one a round trip
    /// spent being told to stop, and each one reported in the grid as a repository that could not
    /// be reached.
    fn note_refusal(&self, error: &RelayError) {
        if let RelayError::RateLimited { retry_after, .. } = error {
            self.budget.borrow_mut().rate_limited(*retry_after);
        }
    }

    /// Records a retrieval and reports whether it was permitted to happen at all.
    ///
    /// Called once per request. What comes back is charged with [`RelayFetcher::charge_bytes`],
    /// which leaves the fetch count alone.
    fn afford(&self, bytes: usize) -> bool {
        let mut budget = self.budget.borrow_mut();
        let allowed = budget.available();
        budget.spend(bytes);
        allowed
    }

    /// Charges the bytes a response brought back against the retrieval [`RelayFetcher::afford`]
    /// already counted.
    fn charge_bytes(&self, bytes: usize) {
        self.budget.borrow_mut().spend_bytes(bytes);
    }
}

impl Default for RelayFetcher {
    fn default() -> Self {
        RelayFetcher::new()
    }
}

impl UriFetcher for RelayFetcher {
    async fn get(&self, uri: &str, limits: FetchLimits) -> FetchOutcome {
        if !self.afford(0) {
            return FetchOutcome::default();
        }
        let start = Instant::now();
        // The timeout is the one validation states for the same kind of retrieval. The byte cap is
        // the service's to enforce, as it is for validation's retrievals through the relay.
        let outcome = relay_fetch(uri, Some(limits.timeout)).await;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        match outcome {
            // The status is reported by the checker, not translated here: a 404 on an authority
            // information access URI is a fact about the certificate, and the grid says so.
            Ok(r) if r.status == 200 => {
                self.charge_bytes(r.body.len());
                FetchOutcome {
                    ok: true,
                    body: r.body,
                    elapsed_ms,
                }
            }
            Err(e) => {
                self.note_refusal(&e);
                FetchOutcome {
                    elapsed_ms,
                    ..Default::default()
                }
            }
            Ok(_) => FetchOutcome {
                elapsed_ms,
                ..Default::default()
            },
        }
    }

    async fn post_ocsp(&self, uri: &str, request: &[u8], limits: FetchLimits) -> FetchOutcome {
        if !self.afford(request.len()) {
            return FetchOutcome::default();
        }
        let start = Instant::now();
        let outcome = relay_ocsp(uri, request, Some(limits.timeout)).await;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        match outcome {
            Ok(r) if r.status == 200 => {
                self.charge_bytes(r.body.len());
                FetchOutcome {
                    ok: true,
                    body: r.body,
                    elapsed_ms,
                }
            }
            Err(e) => {
                self.note_refusal(&e);
                FetchOutcome {
                    elapsed_ms,
                    ..Default::default()
                }
            }
            Ok(_) => FetchOutcome {
                elapsed_ms,
                ..Default::default()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal ends retrieval for the whole run, not just the request that met it. The three
    /// phases run one after another, so without this a limit reached while chasing certificates
    /// would be met again by CRL retrieval and again by OCSP -- each one a round trip guaranteed to
    /// be refused, spending the client's request allowance on being told to stop.
    #[test]
    fn a_refusal_stops_the_rest_of_the_run() {
        let mut budget = FetchBudget::new();
        assert!(budget.available());
        budget.rate_limited(Some(43));
        assert!(
            !budget.available(),
            "a rate-limited run must not keep retrieving"
        );
    }

    /// The two ways retrieval stops are not the same news. A spent budget says the run was bigger
    /// than one click is allowed to be; a refusal says to come back later, and says when.
    #[test]
    fn the_stop_reason_distinguishes_a_spent_budget_from_a_refusal() {
        let mut spent = FetchBudget::new();
        spent.spend(MAX_BYTES);
        let reason = spent.stop_reason();
        assert!(reason.contains("budget"), "{reason}");
        // Both bounds say "rate limited", because that is the word on the badge a reader is
        // holding when they go looking for the explanation. A note wearing a different word than
        // the badge it explains is a note nobody finds.
        assert!(reason.to_lowercase().contains("rate limited"), "{reason}");
        assert!(
            !reason.contains("second"),
            "there is no wait for a budget that resets on the next run: {reason}"
        );

        let mut refused = FetchBudget::new();
        refused.rate_limited(Some(43));
        let reason = refused.stop_reason();
        assert!(reason.contains("Rate limited by the service"), "{reason}");
        assert!(
            reason.contains("43"),
            "the wait is the actionable part: {reason}"
        );

        // A service that refuses without a Retry-After still gets a usable sentence rather than a
        // dangling "try again in  seconds".
        let mut refused = FetchBudget::new();
        refused.rate_limited(None);
        let reason = refused.stop_reason();
        assert!(reason.contains("Rate limited by the service"), "{reason}");
        assert!(!reason.contains("second"), "{reason}");
    }

    #[test]
    fn a_budget_stops_at_its_limits() {
        let mut budget = FetchBudget::new();
        assert!(budget.available());
        budget.spend(MAX_BYTES);
        assert!(!budget.available(), "a spent byte budget stops retrieval");

        let mut budget = FetchBudget::new();
        for _ in 0..MAX_FETCHES {
            assert!(budget.available());
            budget.spend(1);
        }
        assert!(!budget.available(), "a spent fetch budget stops retrieval");
    }

    /// A request and the bytes it brings back are one retrieval. Charging the fetch on the way out
    /// and again on the way in halves the allowance `for_certificates` computes.
    #[test]
    fn bytes_charged_after_a_request_are_not_a_second_retrieval() {
        let mut budget = FetchBudget::new();
        for _ in 0..MAX_FETCHES {
            assert!(budget.available());
            budget.spend(0);
            budget.spend_bytes(1);
        }
        assert!(!budget.available(), "a spent fetch budget stops retrieval");
    }

    /// The tier is what a person reads before deciding, so each arm has to say something different
    /// about what leaves the page -- and the local one has to promise nothing does.
    #[test]
    fn each_tier_states_what_leaves_the_page() {
        assert!(!Tier::default().retrieves());
        assert!(Tier::Relayed.retrieves());
        assert!(Tier::Local.hint().contains("Nothing leaves this page"));
        assert_ne!(Tier::Local.hint(), Tier::Relayed.hint());
    }
}
