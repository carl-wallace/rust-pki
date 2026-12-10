//! Contains utility functions related to downloading artifacts from URIs
//!

#[cfg(feature = "remote")]
use crate::*;

// Both moved to `util::pdv_utilities`, beside the other URI collectors, so they build without `std`.
// Re-exported here so the paths they were published under, through this module and `builder`, keep
// resolving.
pub use crate::util::pdv_utilities::{
    collect_uris_from_aia_and_sia_for_graph_build, collect_uris_from_aia_and_sia_from_ta,
};

#[cfg(feature = "remote")]
use log::{debug, error, info, warn};

#[cfg(feature = "remote")]
use cms::{content_info::ContentInfo, signed_data::SignedData};

use cfg_if::cfg_if;
cfg_if! {
    if #[cfg(feature = "remote")] {
        use crate::{Error, PkiEnvironment, Result};
        use crate::builder::file_utils::now_unix_secs;
        use crate::source::cert_source::CertFile;
        use crate::util::pdv_utilities::{
            is_self_issued, is_self_signed_with_buffer, trim_to_outer_der_sequence, valid_at_time,
        };
        use alloc::collections::BTreeMap;
        use der::{Decode, Encode};
        use x509_cert::certificate::{CertificateInner,Raw};
        use sha2::{Digest, Sha256};
        use std::fs::File;
        use std::io::Write;
        use std::path::{Component, PathBuf, Path};
        use std::str::FromStr;
        use std::sync::OnceLock;
        use std::time::Duration;
    }
}

/// Returns a process-wide [`reqwest::Client`] shared across every artifact download (CRL, OCSP, and
/// AIA/SIA fetches). Building a fresh client per request throws away reqwest's connection pool,
/// forcing a new TCP+TLS handshake for every fetch on the enrollment hot path; a single pooled
/// client amortizes connection setup across requests. The shared client carries no default timeout
/// -- each call site applies a per-request bound via [`reqwest::RequestBuilder::timeout`], taken
/// from [`PS_CRL_TIMEOUT`], [`PS_OCSP_TIMEOUT`] or [`PS_AIA_TIMEOUT`] according to what it fetches.
///
/// Returns `None` (logged once) if the client could not be built -- e.g. the TLS backend failed to
/// initialize -- which callers translate into a network error.
#[cfg(feature = "remote")]
pub(crate) fn shared_http_client() -> Option<&'static reqwest::Client> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| match reqwest::Client::builder().build() {
            Ok(client) => Some(client),
            Err(e) => {
                error!("Failed to build the shared HTTP client: {e}");
                None
            }
        })
        .as_ref()
}

/// An [`HttpClientSource`] that routes certval's retrievals through an HTTP proxy.
///
/// The common case of supplying a client, without the caller naming a [`reqwest`] type:
///
/// ```no_run
/// # use certval::*;
/// # fn main() -> Result<()> {
/// let mut pe = PkiEnvironment::default();
/// pe.set_http_client_source(Box::new(ProxiedHttpClient::new("http://proxy.example.com:8080")?));
/// # Ok(())
/// # }
/// ```
///
/// # This replaces the environment's proxy settings rather than adding to them
///
/// `reqwest` reads `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` from the environment by default, so
/// certval already follows a system proxy with nothing registered at all. Setting one here turns
/// that detection **off** and uses only what is given — which is what makes it predictable, but
/// means a caller who expects both will find the environment ignored. Where the environment
/// already says the right thing, register nothing.
///
/// The client carries no default timeout, matching the built-in one: every call site applies its
/// own per-request bound from the path settings, which would silently override a client-level one.
#[cfg(feature = "remote")]
pub struct ProxiedHttpClient {
    client: reqwest::Client,
}

#[cfg(feature = "remote")]
impl ProxiedHttpClient {
    /// Builds a client routing through `proxy_uri`, for all schemes.
    ///
    /// Fails if the URI is not a proxy URI reqwest accepts, or if the client cannot be built —
    /// reported here, where the caller can still do something about it, rather than at the first
    /// retrieval.
    pub fn new(proxy_uri: &str) -> Result<Self> {
        let proxy = reqwest::Proxy::all(proxy_uri).map_err(|e| {
            error!(
                "Failed to parse {proxy_uri} as a proxy URI: {}",
                error_chain(&e)
            );
            Error::NetworkError
        })?;
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .build()
            .map_err(|e| {
                error!("Failed to build a proxied HTTP client: {}", error_chain(&e));
                Error::NetworkError
            })?;
        Ok(ProxiedHttpClient { client })
    }
}

#[cfg(feature = "remote")]
impl HttpClientSource for ProxiedHttpClient {
    fn client(&self) -> Result<reqwest::Client> {
        Ok(self.client.clone())
    }
}

/// `e` followed by each error in its source chain. reqwest's own message stops at "error sending
/// request"; the cause -- a failed lookup, a refused connection, a timeout -- is in the chain.
#[cfg(feature = "remote")]
pub(crate) fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        out.push_str(": ");
        out.push_str(&cause.to_string());
        source = cause.source();
    }
    out
}

/// The note to log when a response came from somewhere other than the URI asked for, or `None`
/// when it did not. A repository that redirects -- to another host, another path or another scheme
/// -- is a fact about that PKI worth reporting, and the client follows the redirect without saying
/// so.
///
/// Compared as parsed URLs, because the client normalizes what it was given (`http://host?x` comes
/// back as `http://host/?x`) and that is not a redirect. A difference only in a trailing `/` is not
/// reported either: a responder named by its bare authority does that on every request.
#[cfg(feature = "remote")]
pub(crate) fn redirect_note(requested: &str, landed: &reqwest::Url) -> Option<String> {
    if reqwest::Url::parse(requested).is_ok_and(|asked| &asked == landed) {
        return None;
    }
    if landed.as_str().trim_end_matches('/') == requested.trim_end_matches('/') {
        return None;
    }
    Some(format!("{requested} redirected to {landed}"))
}

/// Reads a fetched HTTP response body into memory while enforcing `max_bytes` as it streams, so a
/// hostile or misconfigured responder cannot exhaust memory with an unbounded body. Reading the whole
/// body up front (reqwest's `bytes()`) allocates it in full before any size or parse check runs, so
/// the cap must be applied at ingest -- here, over the streamed chunks.
///
/// The `Content-Length` header is attacker-controlled and absent on chunked responses, so it serves
/// only as a fast-fail hint (a claimed length over the cap is rejected before any body is read); the
/// running byte count over the streamed chunks is the authoritative guard. `label` names the source
/// in log messages. Returns [`Error::LengthError`] if the body exceeds `max_bytes` and
/// [`Error::NetworkError`] on a transport error mid-stream.
#[cfg(feature = "remote")]
pub async fn read_capped_body(
    mut response: reqwest::Response,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>> {
    if let Some(len) = response.content_length() {
        if len > max_bytes {
            debug!("{label} reported a {len}-byte body exceeding the {max_bytes}-byte cap");
            return Err(Error::LengthError);
        }
    }

    let mut buf: Vec<u8> = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len() as u64 + chunk.len() as u64 > max_bytes {
                    debug!("{label} streamed a body exceeding the {max_bytes}-byte cap");
                    return Err(Error::LengthError);
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                debug!("Failed to read body from {label} with {}", error_chain(&e));
                return Err(Error::NetworkError);
            }
        }
    }
    Ok(buf)
}

/// Name of the map recording what each URI last wrote into a download folder.
///
/// Beside the artifacts rather than beside the last-modified map, because its entries are relative
/// to this folder and so travel with it.
#[cfg(feature = "remote")]
pub const FETCHED_ARTIFACTS_NAME: &str = "fetched_artifacts.json";

/// Reads the URI-to-artifact map from `path`, or an empty map when there is none to read.
///
/// **An absent or unreadable map degrades to today's behaviour and not to a wrong answer.** With no
/// entry for a URI the conditional request is simply not made, so the artifact is fetched again --
/// a redundant transfer at worst. That is also the migration path: every existing download folder
/// starts without one.
#[cfg(feature = "remote")]
fn read_fetched_artifacts(path: &Path) -> BTreeMap<String, Vec<String>> {
    let Ok(bytes) = std::fs::read(path) else {
        return BTreeMap::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

/// Writes the URI-to-artifact map, best effort.
///
/// A write that fails costs the next run a re-fetch, which is the same cost as never having written
/// it, so it is logged rather than surfaced.
#[cfg(feature = "remote")]
fn write_fetched_artifacts(path: &Path, artifacts: &BTreeMap<String, Vec<String>>) {
    match serde_json::to_vec_pretty(artifacts) {
        Ok(json) => {
            if let Err(e) = std::fs::write(path, json) {
                debug!("Failed to write {} with {e}", path.display());
            }
        }
        Err(e) => debug!("Failed to serialize the fetched-artifact map with {e:?}"),
    }
}

/// `save_certs_from_p7` takes a buffer that notionally contains a degenerate certs-only SignedData
/// message and returns buffers containing the resulting certificates via the `buffers` parameter,
/// discarding any duplicates.
///
/// A file containing the certificate is written to a location that uses the filename parameter as
/// a base to which an index is added before saving via [`save_cert`]. Certificates that are not
/// valid at the indicated time of interest are discarded as well.
///
/// `filename` is `None` when the caller named no folder to keep downloads in; see [`save_cert`].
/// The certificates still reach `buffers`.
#[cfg(feature = "remote")]
fn save_certs_from_p7(
    pe: &PkiEnvironment,
    filename: Option<&Path>,
    bytes: &[u8],
    target: &str,
    buffers: &mut dyn CertVector,
    time_of_interest: TimeOfInterest,
    written: &mut Vec<String>,
) -> bool {
    let mut at_least_one_saved = false;
    let filename = filename.and_then(|f| f.to_str());

    match ContentInfo::from_der(bytes) {
        Ok(ci) => {
            if let Ok(content) = ci.content.to_der() {
                let sd: der::Result<SignedData> = SignedData::from_der(content.as_slice());
                match sd {
                    Ok(sd) => {
                        for c in sd.certificates.iter() {
                            for (i, a) in c.0.iter().enumerate() {
                                // One name per certificate in the message, or none at all when
                                // there is nowhere to write them. The index counts certificates
                                // within the set, not sets: `certificates` is an `Option`, so
                                // enumerating it yields at most one item and every certificate in a
                                // bundle was written to `_0`, each overwriting the last. The run
                                // that fetched them was unaffected -- they all reach `buffers` --
                                // so this cost only reuse, and only a later run noticed.
                                let pb = filename.map(|f| {
                                    #[allow(irrefutable_let_patterns)]
                                    let Ok(pb) = PathBuf::from_str(&format!("{f}_{i}.der"));
                                    pb
                                });
                                if let Ok(enccert) = a.to_der() {
                                    if save_cert(
                                        pe,
                                        pb.as_deref(),
                                        enccert.as_slice(),
                                        target,
                                        buffers,
                                        time_of_interest,
                                        written,
                                    ) {
                                        at_least_one_saved = true;
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        error!("Failed to parse SignedData from {target} with {e:?}");
                    }
                }
            }
        }
        Err(e) => {
            error!("Failed to parse ContentInfo from {target} with {e:?}");
        }
    }
    at_least_one_saved
}

/// `save_cert` takes a buffer that notionally contains a certificate. if the certificate can be parsed,
/// and it is not present in `buffers`, then it is appended to `buffers` and, when `filename` names
/// somewhere to put it, written there. The attempt to write a file is "best effort". If it fails,
/// life goes on.
///
/// `filename` is `None` when the caller named no folder to keep downloads in. The certificate still
/// reaches `buffers`, which is what the run builds paths from; only the copy on disk is skipped.
/// This is a distinct case from a write that fails, and has to be, because the path built from an
/// empty folder is a bare relative name that would drop files into the process's working directory.
#[cfg(feature = "remote")]
fn save_cert(
    pe: &PkiEnvironment,
    filename: Option<&Path>,
    bytes: &[u8],
    target: &str,
    buffers: &mut dyn CertVector,
    time_of_interest: TimeOfInterest,
    written: &mut Vec<String>,
) -> bool {
    let mut saved = false;
    let filename = filename.and_then(|f| f.to_str());

    let r = CertificateInner::from_der(bytes);
    match r {
        Ok(cert) => {
            if let Err(_e) = valid_at_time(cert.tbs_certificate(), time_of_interest, true) {
                debug!("Ignoring certificate downloaded from {target} as not valid at indicated time of interest ({time_of_interest})");
                return saved;
            }

            match is_self_signed_with_buffer(pe, &cert, bytes) {
                Ok(true) => {
                    debug!("Ignoring certificate downloaded from {target} as self-signed");
                    return saved;
                }
                Ok(false) => {}
                // A self-issued certificate whose signature cannot be checked is treated as
                // self-signed, so an anchor never enters the pool as an intermediate.
                Err(e) => {
                    if is_self_issued(&cert) {
                        debug!("Ignoring certificate downloaded from {target} as self-issued with a signature that could not be checked: {e:?}");
                        return saved;
                    }
                }
            }

            // Store what the certificate actually is, not what arrived around it. A certificate
            // read from a file reaches the pool through decode_pem_to_der, which ends in this same
            // trim, so normalizing here keeps the two entry paths producing identical bytes for an
            // identical certificate -- and CertFile equality, which the deduplication just below and
            // the dynamic-building loop's "did the pool grow" test both rest on, is byte equality.
            let cf = CertFile {
                bytes: trim_to_outer_der_sequence(bytes.to_vec()),
                filename: target.to_string(),
            };
            if !buffers.contains(&cf) {
                buffers.push(cf);
                saved = true;

                if let Some(filename) = filename {
                    match File::create(filename) {
                        Ok(mut dest) => {
                            let r = dest.write_all(bytes);
                            match r {
                                // Recorded only on a write that succeeded: the map is a claim that
                                // the file is there, and a claim made about a failed write is the
                                // very thing this exists to stop.
                                Ok(()) => written.push(filename.to_string()),
                                Err(e) => error!("Failed to copy {target} with {e:?}"),
                            }
                        }
                        Err(e) => {
                            error!("Failed to save {filename} with error: {e}");
                        }
                    }
                }
            } else {
                debug!("Ignoring certificate downloaded from {target} as already available");
            }
        }
        Err(e) => {
            error!("Failed to parse certificate from {target} with: {e:?}");
        }
    }
    saved
}

/// What marks a name in the download folder as this URI's, carried by every name
/// [`artifact_name`] builds for it.
#[cfg(feature = "remote")]
fn artifact_tag(uri: &str) -> String {
    buffer_to_hex(&Sha256::digest(uri.as_bytes())[..8])
}

/// The name an artifact fetched from `uri` is kept under in the download folder.
///
/// The last segment of the response URL is kept so the folder stays readable, and a digest of the
/// requested URI is inserted ahead of the extension so two URIs ending in the same segment name two
/// files. The digest is over the URI the run asked for rather than the one the response came from,
/// because that is the key the artifact and last-modified maps are kept under, and it is a 304 for
/// that key which reads these files back.
///
/// A segment that is anything but a single ordinary component is set aside rather than joined: on
/// Windows a segment such as `C:foo` carries a drive prefix, which `Path::join` treats as replacing
/// the download folder.
#[cfg(feature = "remote")]
fn artifact_name(segment: &str, uri: &str) -> String {
    let mut components = Path::new(segment).components();
    let segment = match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => segment,
        _ => "tmp.bin",
    };
    let tag = artifact_tag(uri);
    match segment.rsplit_once('.') {
        Some((stem, ext)) => format!("{stem}-{tag}.{ext}"),
        None => format!("{segment}-{tag}"),
    }
}

/// fetch_to_buffer takes an array of URIs to process along with with a folder name and buffer array
/// to receive downloaded certificates.
///
/// Other parameters are used to limit actions taken by this function. The `start_index` indicates how
/// many URIs to skip in the `uris` parameter. The `last_mod_map` and `blocklist` limit interactions
/// with remote resources, potentially avoiding downloads for resource that have not changed since
/// previous download or avoiding connections to blocklisted resources. The `time_of_interest`` is used
/// to discard certificates that are not time valid at the time of interest.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "remote")]
pub async fn fetch_to_buffer(
    pe: &PkiEnvironment,
    uris: &[String],
    folder: &str,
    buffers: &mut dyn CertVector,
    start_index: usize,
    last_mod_map: &mut BTreeMap<String, String>,
    blocklist: &mut BTreeMap<String, u64>,
    time_of_interest: TimeOfInterest,
    timeout: Duration,
    max_bytes: u64,
    blocklist_ttl: Duration,
) -> Result<()> {
    // Downloaded artifacts are saved for future use, create a path object for that folder. An empty
    // folder means the caller has nowhere to keep them -- a run writing fetched certificates to a
    // CAPI store rather than to disk, for one -- and is not the same as a folder that turns out to
    // be unwritable: joining a name onto an empty path yields a bare relative name, which would
    // scatter downloads through the process's working directory.
    let path = match folder.is_empty() {
        true => None,
        false => Some(Path::new(folder)),
    };

    // What each URI last produced in this folder, so a 304 can be answered from disk instead of
    // losing the artifact. Kept beside the artifacts rather than beside the last-modified map: the
    // names are relative to this folder, so moving or copying a download folder carries the record
    // with it instead of invalidating it.
    let artifacts_path = path.map(|p| p.join(FETCHED_ARTIFACTS_NAME));
    let mut artifacts: BTreeMap<String, Vec<String>> = artifacts_path
        .as_deref()
        .map(read_fetched_artifacts)
        .unwrap_or_default();
    let artifacts_as_read = artifacts.clone();

    let client = match pe.http_client() {
        Ok(client) => client,
        Err(e) => {
            error!("Failed to prepare an HTTP client to fetch certificates: {e:?}");
            return Err(e);
        }
    };

    // Where the blocklist is kept, for the messages that say a URI was added to it or skipped
    // because of it: the caller saves it beside the downloads, or keeps it only for the run.
    let blocklist_file = path.map(|_| uri_blocklist_file(folder));

    // URIs may be piled up by the caller with the start_index used to ignore URIs that were
    // already processed.
    for target in uris.iter().skip(start_index) {
        // Skip targets on the blocklist (like URIs from an intranet) until their entries expire.
        match blocklist.get(target) {
            Some(expires_at) if *expires_at > now_unix_secs() => {
                warn!(
                    "Skipping {target}: on the URI blocklist {}",
                    blocklist_entry_note(*expires_at, blocklist_file.as_deref())
                );
                continue;
            }
            Some(_) => {
                blocklist.remove(target);
                info!("The URI blocklist entry for {target} has expired; fetching it again");
            }
            None => {}
        }

        // The files this URI produced last time, if they are all still there. A 304 is only worth
        // asking for when the answer can be honoured: the last-modified map on its own asserts that
        // a copy exists somewhere and nothing checks, so a folder that has been tidied or moved
        // leaves the next run told "unchanged" and coming away with nothing.
        //
        // Rather than re-requesting after an unhonourable 304, the conditional request is simply not
        // made -- the same outcome without a wasted round trip, and it cannot strand material.
        let readable: Vec<String> = match (path, artifacts.get(target)) {
            (Some(folder), Some(names)) => {
                // A name recorded before artifacts were named per URI carries no tag, and the file
                // it points at may be another URI's. Counting those as absent costs one
                // unconditional fetch, after which the map holds names this URI owns.
                let tag = artifact_tag(target);
                let all_present = names
                    .iter()
                    .all(|n| n.contains(&tag) && folder.join(n).is_file());
                match all_present {
                    true => names.clone(),
                    false => vec![],
                }
            }
            _ => vec![],
        };

        // Read saved last modified time, if any, for use in avoiding unnecessary download below
        let h = match readable.is_empty() {
            true => "",
            false => last_mod_map.get(target).map(|s| s.as_str()).unwrap_or(""),
        };

        // Announced after the last-modified map is consulted rather than before it, and as a check
        // rather than a download, because a URI the map knows is usually answered 304 with no bytes
        // moving. Saying "Downloading" ahead of the request made a run that transferred nothing read
        // as one re-fetching everything, and made the empty download folder that a 304 leaves behind
        // look like a second fault. Every URI reaching here now says what became of it: checked,
        // then fetched, unchanged, or skipped.
        if h.is_empty() {
            info!("Fetching {target}");
        } else {
            info!("Checking {target} (If-Modified-Since: {h})");
        }

        let response = if h.is_empty() {
            client.get(target).timeout(timeout).send().await
        } else {
            client
                .get(target)
                .header("If-Modified-Since", h)
                .timeout(timeout)
                .send()
                .await
        };

        // read the content type (though this is such a mess may want to just try cert then try
        // PKCS7, or vice versa, instead of bothering)
        let mut content_type = String::new();
        match response {
            Ok(response) => {
                if let Some(note) = redirect_note(target, response.url()) {
                    info!("{note}");
                }
                let fname_from_response = response
                    .url()
                    .path_segments()
                    .and_then(|mut segments| segments.next_back())
                    .filter(|&name| !name.is_empty())
                    .unwrap_or("tmp.bin");

                // Seen it before. Nothing was transferred, so the copies already on disk are what
                // this URI contributes to the run -- read back rather than skipped, which is what
                // made a warm cache quietly narrow the pool it was supposed to widen.
                if 304 == response.status() {
                    let mut back = 0;
                    for name in &readable {
                        let Some(folder) = path else { continue };
                        let Ok(bytes) = std::fs::read(folder.join(name)) else {
                            continue;
                        };
                        // Through the same gate a fresh download goes through, so a certificate that
                        // has since expired or that this run would refuse is refused here too. The
                        // file is already on disk, so nothing is written again.
                        let mut ignored = vec![];
                        if save_cert(
                            pe,
                            None,
                            bytes.as_slice(),
                            target,
                            buffers,
                            time_of_interest,
                            &mut ignored,
                        ) {
                            back += 1;
                        }
                    }
                    info!("Unchanged, {back} artifact(s) read from {folder}: {target}");
                    continue;
                }

                let last_mod = response.headers().get("Last-Modified");
                if let Some(last_mod) = last_mod {
                    if let Ok(s) = last_mod.to_str() {
                        last_mod_map.insert(target.to_string(), s.to_string());
                    }
                }

                let content_type_header = response.headers().get("Content-Type");
                if let Some(content_type_val) = content_type_header {
                    if let Ok(s) = content_type_val.to_str() {
                        content_type = s.to_string();
                    }
                }

                // some things "succeed" when handing us an HTML page with an error. skip those.
                if "text/html" == content_type {
                    info!("Skipping an HTML response rather than an artifact: {target}");
                    continue;
                }

                let fname = path.map(|p| p.join(artifact_name(fname_from_response, target)));

                match read_capped_body(response, max_bytes, target).await {
                    Ok(bytes) => {
                        info!("Fetched {} bytes from {target}", bytes.len());
                        // What this URI writes on this pass, recorded so a later 304 can be answered
                        // from the folder rather than losing the artifact.
                        let mut written: Vec<String> = vec![];

                        // save_certs_from_p7
                        if "application/pkcs7-mime" == content_type {
                            save_certs_from_p7(
                                pe,
                                fname.as_deref(),
                                bytes.as_ref(),
                                target,
                                buffers,
                                time_of_interest,
                                &mut written,
                            );
                        } else if "application/x-x509-ca-cert" == content_type {
                            save_cert(
                                pe,
                                fname.as_deref(),
                                bytes.as_ref(),
                                target,
                                buffers,
                                time_of_interest,
                                &mut written,
                            );
                        } else {
                            let r = CertificateInner::<Raw>::from_der(bytes.as_ref());
                            match r {
                                Ok(_) => {
                                    save_cert(
                                        pe,
                                        fname.as_deref(),
                                        bytes.as_ref(),
                                        target,
                                        buffers,
                                        time_of_interest,
                                        &mut written,
                                    );
                                }
                                Err(_) => {
                                    save_certs_from_p7(
                                        pe,
                                        fname.as_deref(),
                                        bytes.as_ref(),
                                        target,
                                        buffers,
                                        time_of_interest,
                                        &mut written,
                                    );
                                }
                            }
                        }

                        // Recorded relative to the folder, so the record survives the folder being
                        // moved or copied. A URI that wrote nothing this pass keeps whatever it
                        // claimed before rather than being cleared: the earlier files may still be
                        // there, and the presence check above is what decides whether they count.
                        let relative: Vec<String> = match path {
                            Some(folder) => written
                                .iter()
                                .filter_map(|w| {
                                    Path::new(w)
                                        .strip_prefix(folder)
                                        .ok()
                                        .and_then(|r| r.to_str())
                                        .map(|r| r.to_string())
                                })
                                .collect(),
                            None => vec![],
                        };
                        if !relative.is_empty() {
                            artifacts.insert(target.to_string(), relative);
                        }
                    }
                    Err(e) => {
                        error!("Failed to download {target} with {e:?}");
                    }
                }
            }
            Err(e) => {
                let expires_at = now_unix_secs() + blocklist_ttl.as_secs();
                blocklist.insert(target.clone(), expires_at);
                error!(
                    "Failed to process {target} with {}; added to the URI blocklist {}",
                    error_chain(&e),
                    blocklist_entry_note(expires_at, blocklist_file.as_deref())
                );
            }
        }
    }

    // Written only when a URI's record changed, so a fetch that wrote nothing new leaves the folder
    // exactly as it found it: something keyed on the folder's contents, such as pittv3's graph
    // cache, sees a change only when there is one.
    if let Some(p) = artifacts_path.as_deref() {
        if artifacts != artifacts_as_read {
            write_fetched_artifacts(p, &artifacts);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "remote")]
    use super::artifact_name;

    /// Generic names such as `ca.p7c` and `cacert.crt` recur across unrelated PKIs, and the file
    /// written for one URI used to be the file a 304 for the other read back.
    #[cfg(feature = "remote")]
    #[test]
    fn uris_sharing_a_segment_name_two_files() {
        let a = artifact_name("ca.p7c", "http://a.example/pki/ca.p7c");
        let b = artifact_name("ca.p7c", "http://b.example/pki/ca.p7c");
        assert_ne!(a, b);
        assert!(a.starts_with("ca-") && a.ends_with(".p7c"), "{a}");
        assert!(b.starts_with("ca-") && b.ends_with(".p7c"), "{b}");
    }

    /// Every Let's Encrypt intermediate publishes its caIssuers as a bare host with a trailing
    /// slash, so each one arrives with no segment at all and is offered here as `tmp.bin`.
    #[cfg(feature = "remote")]
    #[test]
    fn uris_with_no_segment_name_two_files() {
        let r10 = artifact_name("tmp.bin", "http://r10.i.lencr.org/");
        let r11 = artifact_name("tmp.bin", "http://r11.i.lencr.org/");
        assert_ne!(r10, r11);
        assert!(r10.starts_with("tmp-") && r10.ends_with(".bin"), "{r10}");
    }

    #[cfg(feature = "remote")]
    #[test]
    fn a_segment_without_an_extension_keeps_none() {
        let name = artifact_name("cacert", "http://example.test/cacert");
        assert!(name.starts_with("cacert-"), "{name}");
        assert!(!name.contains('.'), "{name}");
    }

    /// The artifact map records what a URI wrote and a later 304 reads those names back, so the
    /// name has to be a function of the URI alone.
    #[cfg(feature = "remote")]
    #[test]
    fn one_uri_names_one_file() {
        let uri = "http://example.test/pki/ca.p7c";
        assert_eq!(artifact_name("ca.p7c", uri), artifact_name("ca.p7c", uri));
    }

    /// The read-back of a 304 accepts only names carrying this tag, so every name built for a URI
    /// has to carry it.
    #[cfg(feature = "remote")]
    #[test]
    fn every_name_carries_the_uri_tag() {
        let uri = "http://example.test/pki/ca.p7c";
        let tag = super::artifact_tag(uri);
        assert!(artifact_name("ca.p7c", uri).contains(&tag));
        assert!(artifact_name("cacert", uri).contains(&tag));
        assert!(artifact_name("..", uri).contains(&tag));
    }

    #[cfg(feature = "remote")]
    #[test]
    fn a_segment_that_is_not_one_ordinary_component_is_set_aside() {
        let name = artifact_name("..", "http://example.test/whatever");
        assert!(name.starts_with("tmp-") && name.ends_with(".bin"), "{name}");
    }

    /// `Path::join` treats a drive-prefixed component as replacing what it is joined to, so such a
    /// segment would write outside the download folder.
    #[cfg(all(feature = "remote", windows))]
    #[test]
    fn a_drive_prefixed_segment_is_set_aside() {
        let name = artifact_name("C:foo", "http://example.test/C:foo");
        assert!(name.starts_with("tmp-") && name.ends_with(".bin"), "{name}");
    }

    /// A live blocklist entry skips the URI and is left as it was; an expired one lets it be tried
    /// again. The URI here cannot answer, so trying it again records it afresh with a new expiry.
    #[cfg(feature = "remote")]
    #[tokio::test]
    async fn an_expired_blocklist_entry_is_tried_again() {
        use crate::builder::file_utils::now_unix_secs;
        use crate::*;
        use alloc::collections::BTreeMap;
        use core::time::Duration;

        // Port 9 (discard) on the loopback address: refused at once, or failing within the timeout.
        let uri = "http://127.0.0.1:9/ca.p7c".to_string();
        let mut pe = PkiEnvironment::new();
        pe.populate_5280_pki_environment();
        let toi = TimeOfInterest::from_unix_secs(now_unix_secs()).unwrap();

        let live = now_unix_secs() + 3600;
        let mut blocklist = BTreeMap::from([(uri.clone(), live)]);
        let mut source = CertSource::new();
        fetch_to_buffer(
            &pe,
            core::slice::from_ref(&uri),
            "",
            &mut source,
            0,
            &mut BTreeMap::new(),
            &mut blocklist,
            toi,
            Duration::from_secs(2),
            1 << 20,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();
        assert_eq!(
            Some(&live),
            blocklist.get(&uri),
            "a live entry is left alone"
        );

        let mut blocklist = BTreeMap::from([(uri.clone(), 1)]);
        fetch_to_buffer(
            &pe,
            core::slice::from_ref(&uri),
            "",
            &mut source,
            0,
            &mut BTreeMap::new(),
            &mut blocklist,
            toi,
            Duration::from_secs(2),
            1 << 20,
            Duration::from_secs(3600),
        )
        .await
        .unwrap();
        let renewed = *blocklist
            .get(&uri)
            .expect("the failed retry is recorded again");
        assert!(
            renewed > now_unix_secs(),
            "recorded afresh, not left expired: {renewed}"
        );
    }
}
