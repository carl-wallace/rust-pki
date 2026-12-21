//! Certification path validation shared by the PITTv3 GUI frontends.
//!
//! Built on certval with no-default-features, so this compiles for `wasm32-unknown-unknown` as
//! well as the host: nothing here reaches the filesystem, the network, or the clock beyond
//! `web_time::Instant`. The frontend supplies the trust material as bytes it has already
//! obtained — fetched in the browser, read from disk on the desktop, or handed over by a server —
//! so the same validation path serves every frontend and no frontend forks it.

use std::cell::Cell;
use std::io::{Cursor, Read};
#[cfg(feature = "revocation")]
use std::sync::Arc;

use certval::*;
use pittv3_lib::crypto::{populate_with_crypto, CryptoProvider};
#[cfg(feature = "installroot")]
use pittv3_lib::installroot::installroot_from_bytes;
use pittv3_lib::report::{CertSummary, NoPathsContext, PathReport, TargetReport, TargetStatus};
use web_time::Instant;

use crate::retrieval::{MemoryCrlSource, OcspResponses};

// Re-exported so callers taking the validation API from this module keep getting the line type it
// returns; the type itself lives beside the other UI-facing run output.
pub use crate::gui_results::ResultLine;

fn info(text: String) -> ResultLine {
    ResultLine {
        class: "info",
        text,
    }
}
fn ok(text: String) -> ResultLine {
    ResultLine { class: "ok", text }
}
fn err(text: String) -> ResultLine {
    ResultLine { class: "err", text }
}

/// Re-exported so the frontends keep the name they already use; the implementation lives one layer
/// down in [`pittv3_lib::der_or_pem`].
///
/// Two copies is how the 2026-08-20 bug got in: `validate_target` decoded PEM and the harvest did
/// not, so a PEM target validated normally and contributed nothing to retrieve. Having one is the
/// point — a caller cannot reach for the wrong one if there is only one.
pub use pittv3_lib::der_or_pem::{candidate_certs_in, looks_like_cbor_store, maybe_pem};

/// A [`PkiEnvironment`] prepared for validation: trust anchors and CA
/// certificates parsed and merged, and — when uploads are present — a partial-path discovery pass
/// completed. Preparing this is the expensive part of a run (parsing stores and, above all,
/// discovering partial paths), so the frontend caches it and reuses it across Validate clicks while
/// the trust anchors, CA certificates and settings are unchanged. Only the target certificates then
/// need differ, and re-validating them skips reparse and rediscovery entirely.
pub struct PreparedValidation {
    /// Fully populated environment with the trust-anchor and certificate sources registered
    pe: PkiEnvironment,
    /// CRLs the frontend has retrieved for this run. Registered on `pe` as a clone sharing these
    /// contents, so a CRL added after preparation is consulted by the next validation without the
    /// environment being rebuilt — which matters because rebuilding it means rediscovering partial
    /// paths, the expensive step this type exists to avoid repeating.
    crls: MemoryCrlSource,
    /// OCSP responses the frontend has retrieved for this run. Not registered on `pe`, because
    /// certval has no OCSP source to register one with: a response reaches the checker only through
    /// a path's `ocsp_responses` slot, so [`validate_target`] fills those from here each time it
    /// builds a path.
    ocsp: OcspResponses,
    /// The graph this preparation built, when it built one, as the CBOR a certificate store takes.
    ///
    /// Kept because the certificate source is *moved* into `pe` a line after the paths are
    /// discovered and the environment offers no way back to it, so a run that did the expensive
    /// work had nothing to show for it afterwards: every browser bundle carried
    /// `built-graph.cbor`'s absence and replayed by rediscovering what this run already found.
    ///
    /// `None` when nothing was uploaded, and that is the honest answer rather than a saving: with
    /// no uploads the pool is the store as it was fetched, which already carries its partial paths,
    /// so a graph here would be a second copy of the `ca.cbor` beside it. Discovery runs under the
    /// same condition, which is what makes this cost nothing where it is `None` and next to nothing
    /// where it is not -- serializing is a linear walk of the buffers the recursive discovery just
    /// finished with.
    built_graph: Option<Vec<u8>>,
    /// The anchors this preparation assembled -- the store's plus any uploaded -- as the CBOR a
    /// trust anchor store takes, under the same condition as [`Self::built_graph`].
    ///
    /// The anchor half of the same record. The graph's partial paths end at these anchors, and the
    /// trust anchor source is moved into `pe` just as the certificate source is, so without this a
    /// bundle carried the store's anchors and only those uploaded ones a validated path happened to
    /// end at. `None` when nothing was uploaded, for the same reason the graph is.
    built_anchors: Option<Vec<u8>>,
}

impl PreparedValidation {
    /// The environment this run validates against, for a caller that needs to ask what the run
    /// holds — building paths to harvest revocation URIs from, say.
    pub fn environment(&self) -> &PkiEnvironment {
        &self.pe
    }

    /// The CRLs retrieved for this run. Adding to it is how a frontend supplies revocation data:
    /// the checker consults it through the environment, and nothing has to be rebuilt.
    pub fn crl_source(&self) -> &MemoryCrlSource {
        &self.crls
    }

    /// The OCSP responses retrieved for this run. Adding to it is how a frontend supplies one; the
    /// validation path puts it in front of the checker.
    pub fn ocsp_responses(&self) -> &OcspResponses {
        &self.ocsp
    }

    /// The graph this preparation built, or `None` when it built none -- see the field.
    ///
    /// For an exporter: this is what the run made of its inputs, which is not the same fact as the
    /// store it was handed, and a bundle is worth more for carrying both.
    pub fn built_graph(&self) -> Option<&[u8]> {
        self.built_graph.as_deref()
    }

    /// The anchors this preparation assembled, or `None` when nothing was uploaded -- see the field.
    pub fn built_anchors(&self) -> Option<&[u8]> {
        self.built_anchors.as_deref()
    }
}

/// Labels one certificate out of an upload. A single-certificate file keeps its own name; every
/// member of a bundle gets its index appended, so a report can say which one a path used.
///
/// Numbering from zero and only when the file held more than one matches how the relay labels the
/// members of a fetched bundle (`{uri}#{index}`), so uploaded and retrieved sources read alike --
/// and a bare name always means the file held exactly one certificate.
fn numbered(name: &str, i: usize, count: usize) -> String {
    if count > 1 {
        format!("{name}#{i}")
    } else {
        name.to_string()
    }
}

/// Prepares a validation environment from an optional baked-in store plus uploaded trust anchors and
/// intermediate CA certificates: one merged trust-anchor store, one merged CA store, and a single
/// partial-path discovery pass when uploads are present (baked stores ship with paths precomputed).
/// This is the heavy step; validate targets against the result with [`validate_prepared`]. Returns
/// the prepared environment plus informational notes, or fatal notes when preparation cannot yield a
/// usable environment (e.g., no trust anchors).
///
/// `rev_cache` is taken rather than created here so a caller can keep revocation determinations
/// across rebuilds. That matters because uploads and retrieved certificates make the environment
/// stale, and a cache built here would be discarded with it -- costing a re-fetch of revocation data
/// that a retrieval had already paid for. Determinations stay sound across such a rebuild: they are
/// keyed on the issuing key and bounded by the validity of the data behind them, and adding
/// certificates changes which paths exist rather than whether a certificate was revoked. A caller
/// that shares one owes it a `clear()` when the time of interest moves backward or the revocation
/// policy tightens; one that would rather not think about it can pass a fresh cache each time and get
/// the previous behavior. Passing `None` registers no cache at all, so every path determines every
/// status for itself -- slower, and what a caller wants when each path has to stand on its own
/// evidence rather than on an answer reached while validating another one.
pub fn prepare_validation(
    store: Option<(&str, &[u8], &[u8])>,
    tas: &[(String, Vec<u8>)],
    cas: &[(String, Vec<u8>)],
    cps: &CertificationPathSettings,
    #[cfg(feature = "revocation")] rev_cache: Option<&Arc<RevocationCache>>,
    // certval's glob import shadows the 1-arg `Result` alias, so name the 2-arg form explicitly
) -> core::result::Result<(PreparedValidation, Vec<ResultLine>), Vec<ResultLine>> {
    prepare_validation_with_crypto(
        store,
        tas,
        cas,
        cps,
        #[cfg(feature = "revocation")]
        rev_cache,
        &[],
    )
}

/// [`prepare_validation`], with signatures verified by the providers `crypto` names, in that order
/// and no others (see [`populate_with_crypto`]). An empty list is certval's software alone, which is
/// what [`prepare_validation`] uses. A provider this build does not contain is a fatal note.
pub fn prepare_validation_with_crypto(
    store: Option<(&str, &[u8], &[u8])>,
    tas: &[(String, Vec<u8>)],
    cas: &[(String, Vec<u8>)],
    cps: &CertificationPathSettings,
    #[cfg(feature = "revocation")] rev_cache: Option<&Arc<RevocationCache>>,
    crypto: &[CryptoProvider],
    // certval's glob import shadows the 1-arg `Result` alias, so name the 2-arg form explicitly
) -> core::result::Result<(PreparedValidation, Vec<ResultLine>), Vec<ResultLine>> {
    let mut out = vec![];

    let Assembled {
        mut pe,
        ta_store,
        mut cert_source,
        uploaded,
        anchors_uploaded,
    } = assemble(store, tas, cas, cps, crypto, &mut out)?;

    // --- prepare the environment ---
    // The graph and the paths built over it re-present the same CA signatures many times;
    // caching them is sound because a hit means this exact signature already verified under
    // this exact key.
    pe.add_signature_cache(Box::new(DefaultSignatureVerificationCache::new()));
    // Before the source is registered, which moves it -- see `built_graph` below.
    let built_anchors = match uploaded {
        true => ta_store
            .serialize(CertificationPathBuilderFormats::Cbor)
            .ok(),
        false => None,
    };
    pe.add_trust_anchor_source(Box::new(ta_store));
    // Registered empty and always, rather than only when the frontend has CRLs: the source is
    // shared by clone, so a frontend that retrieves one later adds it to the same contents this
    // environment already consults. An empty source answers with no candidates, which is what the
    // checker saw before it existed.
    let crls = MemoryCrlSource::new();
    pe.add_crl_source(Box::new(crls.clone()));
    // The revocation checker consults the status cache before anything else and writes back to it
    // whenever a CRL or an OCSP response determines a status. Both ends iterate the registered
    // caches, so with none registered the first check always answers "not determined" and every
    // determination is discarded -- the same certificate is re-derived on each run and, when the
    // frontend retrieves, re-fetched for. Only Valid and revoked verdicts are cached, and each is
    // served only until the nextUpdate of the data behind it, so an undetermined status never
    // suppresses a retry and a stale one is never reused. The cache belongs to this environment and
    // is discarded with it, which is what keeps it honest when the time of interest changes: that
    // is a settings change, and a settings change rebuilds the environment.
    #[cfg(feature = "revocation")]
    // `None` declines the cache outright, which is not the same as passing an empty one: with no
    // cache registered every path derives every certificate's status from revocation data of its
    // own, so each path accounts for itself. That matters for an export -- a path whose certificates
    // were answered from cache carries a status and no evidence, because the evidence was obtained
    // while validating a different path -- and it is the only way to make a run reach a responder
    // twice on purpose.
    if let Some(rev_cache) = rev_cache {
        pe.add_revocation_cache(Box::new(rev_cache.clone()));
    }
    // Nothing to register for OCSP -- certval has no source for it -- so this is simply carried
    // and consulted when a path is built. See validate_target.
    let ocsp = OcspResponses::new();
    // The baked store ships with precomputed partial paths, so discovery runs only when uploads
    // change the merged set: over the whole merged pool when anchors were uploaded, since partial
    // paths start at the anchors, and only through the additions when certificates alone were.
    // Either way ONCE, cached by the caller across runs. The TA source must be registered first
    // (discovery consults it).
    if anchors_uploaded {
        cert_source.find_all_partial_paths(&pe, cps);
    } else if uploaded {
        cert_source.expand_partial_paths(&pe, cps);
    }
    // Before the source is registered, because registering moves it -- the same reason the anchor
    // rows are read before `add_trust_anchor_source` above. Deliberately *not*
    // `normalize_buffer_labels` first: a label here records where a certificate came from
    // (`bundle.p7c#3`, `https://.../ca.p7c#0`), the same source is about to answer the run's
    // reports under those labels, and reducing them to basenames would blur the record and rename
    // what the tables show. A store built for distribution is the case that wants normalizing, and
    // that is `apply_edits`, not this.
    let built_graph = match uploaded {
        true => cert_source
            .serialize(CertificationPathBuilderFormats::Cbor)
            .ok(),
        false => None,
    };
    pe.set_certificate_source(cert_source);

    Ok((
        PreparedValidation {
            pe,
            crls,
            ocsp,
            built_graph,
            built_anchors,
        },
        out,
    ))
}

/// The trust material a run stands on: one merged trust-anchor source and one merged certificate
/// source, parsed and initialized, with the environment that screened them.
///
/// Handed back before anything is registered, because the two callers want it at exactly that
/// moment and then diverge. Validation registers both sources and keeps only the environment;
/// an inspection registers the anchors, because partial-path discovery consults them, and keeps the
/// certificate source in hand, because what it reports is read through methods inherent to
/// [`CertSource`] rather than through anything the environment exposes.
struct Assembled {
    /// Populated for RFC 5280 processing and carrying a signature cache. Neither source is
    /// registered on it yet.
    pe: PkiEnvironment,
    /// The baked store's anchors plus any uploaded ones.
    ta_store: TaSource,
    /// The baked store's certificates plus any uploaded ones. Partial paths are whatever the store
    /// shipped; discovery has not run.
    cert_source: CertSource,
    /// Whether anything was uploaded alongside the store. A baked store ships with its partial
    /// paths already discovered, so the search runs again only when an upload has changed the
    /// merged pool.
    uploaded: bool,
    /// Whether trust anchors were among the uploads. The partial paths start at the anchors, so
    /// new anchors mean finding them all again; certificates alone extend them.
    anchors_uploaded: bool,
}

/// Builds the sources from a baked store and any uploads, appending a note per input it could not
/// read. Fails only where the result would not be usable by either caller: a store that will not
/// parse, and no trust anchors at all.
fn assemble(
    store: Option<(&str, &[u8], &[u8])>,
    tas: &[(String, Vec<u8>)],
    cas: &[(String, Vec<u8>)],
    cps: &CertificationPathSettings,
    crypto: &[CryptoProvider],
    out: &mut Vec<ResultLine>,
    // certval's glob import shadows the 1-arg `Result` alias, so name the 2-arg form explicitly
) -> core::result::Result<Assembled, Vec<ResultLine>> {
    // Built here rather than after the inputs: reading an InstallRoot stream screens its CA
    // message for self-signed certificates, which needs signature verification.
    let mut pe = PkiEnvironment::default();
    if let Err(e) = populate_with_crypto(&mut pe, crypto) {
        return Err(vec![err(e)]);
    }

    // Certificates an InstallRoot stream named as a trust anchor input carried in its CA message,
    // held until the CA store below exists to take them.
    #[cfg(feature = "installroot")]
    let mut installroot_cas: Vec<CertFile> = vec![];

    // --- trust anchors: baked store (if any) + uploaded TAs (certs or .cbor stores) ---
    let mut ta_store = match store {
        Some((_, ta_cbor, _)) => match TaSource::new_from_cbor(ta_cbor) {
            Ok(t) => t,
            Err(e) => return Err(vec![err(format!("Failed to parse TA store CBOR: {e:?}"))]),
        },
        None => TaSource::new(),
    };
    // Measured across the upload loops rather than taken from `tas.len()`/`cas.len()`, because those
    // count files offered and the summary below claims what is *in use*. The two disagree in both
    // directions: an upload that does not parse is reported and dropped, and one `.p7c` or `.cbor`
    // carries many. Saying "2 uploaded intermediate(s)" beside an error rejecting one of the two is
    // how that read before.
    let uploaded_tas_before = ta_store.len();
    for (name, bytes) in tas {
        // A `.cbor` trust-anchor store (BuffersAndPaths) merges all of its anchors. One that does not
        // decode is reported as a damaged store rather than tried as certificate material, which
        // would report it as a file holding no certificate.
        if looks_like_cbor_store(bytes) {
            match TaSource::new_from_cbor(bytes) {
                Ok(src) => {
                    for cf in src.get_tas() {
                        ta_store.push(cf);
                    }
                }
                Err(e) => out.push(err(format!(
                    "Failed to decode uploaded trust anchor store {name}: {e:?}"
                ))),
            }
            continue;
        }
        // Before candidate_certs_in, which returns any DER SEQUENCE whole as though it were a certificate:
        // a stream is a SEQUENCE, so it would be claimed there and pushed as a certificate-shaped
        // nothing rather than reaching this.
        #[cfg(feature = "installroot")]
        if let Some(inputs) = installroot_from_bytes(&pe, name, bytes) {
            let anchors = inputs.anchors.len();
            for cf in inputs.anchors {
                ta_store.push(cf);
            }
            let cas = inputs.cas.len();
            installroot_cas.extend(inputs.cas);
            out.push(info(format!(
                "Read {anchors} trust anchor(s) and {cas} CA certificate(s) from the InstallRoot stream {name}, signatures not verified"
            )));
            continue;
        }
        // candidate_certs_in rather than maybe_pem: a `.p7c` of cross-certificates and a concatenated PEM
        // bundle each hold several anchors, and taking only the first (or the container itself)
        // fails quietly later rather than here.
        match candidate_certs_in(bytes) {
            Ok(ders) => {
                let count = ders.len();
                for (i, der) in ders.into_iter().enumerate() {
                    ta_store.push(CertFile {
                        filename: numbered(name, i, count),
                        bytes: der,
                    });
                }
            }
            Err(_) => out.push(err(format!(
                "Failed to parse uploaded trust anchor {name} as a PEM/DER certificate, a PKCS#7 certificate bundle, or a CBOR store"
            ))),
        }
    }
    if ta_store.is_empty() {
        return Err(vec![err(
            "No trust anchors are available. Select a built-in store or upload at least one trust anchor."
                .to_string(),
        )]);
    }
    if let Err(e) = ta_store.initialize() {
        return Err(vec![err(format!("Failed to initialize TA store: {e:?}"))]);
    }

    // --- one CA store: the baked store's certificates (with their precomputed partial paths) plus
    // any uploaded intermediates, all in a single pool so path discovery can link across them. An
    // empty CA buffer denotes a trust-anchor-only store (ca_url = None). ---
    let mut cert_source = match store {
        Some((_, _, ca_cbor)) if !ca_cbor.is_empty() => match CertSource::new_from_cbor(ca_cbor) {
            Ok(c) => c,
            Err(e) => return Err(vec![err(format!("Failed to parse CA store CBOR: {e:?}"))]),
        },
        _ => CertSource::new(),
    };
    let uploaded_cas_before = cert_source.len();
    for (name, bytes) in cas {
        // A `.cbor` CA store merges all of its buffers, and one that does not decode is reported
        // as a damaged store; anything else is certificate material.
        if looks_like_cbor_store(bytes) {
            match CertSource::new_from_cbor(bytes) {
                Ok(src) => {
                    for cf in src.get_buffers() {
                        cert_source.push(cf);
                    }
                }
                Err(e) => out.push(err(format!(
                    "Failed to decode uploaded CA store {name}: {e:?}"
                ))),
            }
            continue;
        }
        #[cfg(feature = "installroot")]
        if let Some(inputs) = installroot_from_bytes(&pe, name, bytes) {
            let cas = inputs.cas.len();
            for cf in inputs.cas {
                cert_source.push(cf);
            }
            out.push(info(format!(
                "Read {cas} CA certificate(s) from the InstallRoot stream {name}, signatures not verified"
            )));
            continue;
        }
        match candidate_certs_in(bytes) {
            Ok(ders) => {
                let count = ders.len();
                for (i, der) in ders.into_iter().enumerate() {
                    cert_source.push(CertFile {
                        filename: numbered(name, i, count),
                        bytes: der,
                    });
                }
            }
            Err(_) => out.push(err(format!(
                "Failed to parse uploaded CA certificate {name} as a PEM/DER certificate, a PKCS#7 certificate bundle, or a CBOR store"
            ))),
        }
    }
    #[cfg(feature = "installroot")]
    // After the drain, so CA certificates carried in on an InstallRoot stream count as the uploaded
    // intermediates they are. The per-stream line above says where they came from; this is the total.
    for cf in installroot_cas.drain(..) {
        cert_source.push(cf);
    }
    let uploaded_tas = ta_store.len() - uploaded_tas_before;
    let uploaded_cas = cert_source.len() - uploaded_cas_before;

    if let Err(e) = cert_source.initialize(cps) {
        return Err(vec![err(format!("Failed to initialize CA store: {e:?}"))]);
    }

    match (store, tas.is_empty() && cas.is_empty()) {
        (Some((label, _, _)), true) => out.push(info(format!("Using {label} store"))),
        (Some((label, _, _)), false) => out.push(info(format!(
            "Using {label} store with {uploaded_tas} uploaded trust anchor(s) and {uploaded_cas} uploaded intermediate(s)"
        ))),
        (None, _) => out.push(info(format!(
            "Using {uploaded_tas} uploaded trust anchor(s) and {uploaded_cas} uploaded intermediate(s)"
        ))),
    }

    // Said out loud, because otherwise a run against a trust-anchor-only store reports no paths
    // and gives no reason -- and the reason is arithmetic rather than a failure. The Microsoft
    // root program is the first shipped store of that shape: it publishes roots and no
    // intermediates, so the only certificate such a run holds is the target's, and anything
    // issued below a root has nothing to chain through. The remedy differs by frontend, so this
    // names what is missing and leaves obtaining it to the caller. It says what the inputs held
    // rather than what the run will have: a run that chases adds intermediates after this is
    // written, and the note has to stay true when it does.
    if cert_source.is_empty() {
        out.push(info(
            "No intermediate CA certificates were supplied: a target issued below a trust anchor \
             needs its issuers uploaded or retrieved before a path can be built"
                .to_string(),
        ));
    }

    Ok(Assembled {
        pe,
        ta_store,
        cert_source,
        // From what was added rather than what was offered: an upload that would not parse changes
        // nothing, and rediscovering the whole pool's partial paths for it is wasted work.
        uploaded: uploaded_tas + uploaded_cas > 0,
        anchors_uploaded: uploaded_tas > 0,
    })
}

/// What an inspection was asked besides "describe this store".
///
/// One field, because everything else a view asks about is in the report already and is reached by
/// filtering or selecting it. A target is the exception: it is not in the store, so it has to
/// arrive with the request. Certificates are handed over by the tables themselves, from the source
/// the report came with, rather than by asking for them in advance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InspectRequest {
    /// Also report the partial paths that could certify this certificate, as `(name, bytes)` of an
    /// upload.
    pub paths_for_target: Option<(String, Vec<u8>)>,
}

/// Re-exported so callers taking the inspection API from this module keep getting the type it
/// returns. It lives one layer down because the desktop and the command line produce one too, from
/// paths rather than from bytes.
pub use pittv3_lib::inspect::{unix_secs_as_date, InspectReport, Inspected};

/// Reports what a store holds, without validating anything.
///
/// The report is rows: the anchors, every position in the certificate pool, and every partial path
/// over it. They join on index, so a view can follow a path to the certificates it names and a
/// certificate to the paths that carry it. `certval` renders the same rows as text for the command
/// line, which is what keeps the two accounts of a store from drifting apart.
///
/// The assembly before the rows is this crate's own: a baked store, plus whatever the caller
/// uploaded, merged into one pool whose partial paths are rediscovered when an upload changed it.
pub fn inspect(
    store: Option<(&str, &[u8], &[u8])>,
    tas: &[(String, Vec<u8>)],
    cas: &[(String, Vec<u8>)],
    cps: &CertificationPathSettings,
    request: &InspectRequest,
    // certval's glob import shadows the 1-arg `Result` alias, so name the 2-arg form explicitly
) -> core::result::Result<(Inspected, Vec<ResultLine>), Vec<ResultLine>> {
    let mut out = vec![];
    let Assembled {
        mut pe,
        ta_store,
        mut cert_source,
        uploaded,
        anchors_uploaded,
    } = assemble(store, tas, cas, cps, &[], &mut out)?;

    // Before the anchors are registered, because registering moves them and the rows are a method
    // on the source rather than something the environment exposes.
    let anchors = ta_store.ta_rows();
    // Kept as well as registered: registering hands the store to the environment, and a caller
    // exporting an anchor's bytes needs the store its rows were read from.
    let anchor_source = ta_store.clone();
    pe.add_trust_anchor_source(Box::new(ta_store));

    // A baked store ships with its partial paths already discovered. Uploaded anchors mean
    // discovering them again over the whole merged pool, since partial paths start at the
    // anchors; uploaded certificates alone extend them with the paths through the additions.
    if anchors_uploaded {
        cert_source.find_all_partial_paths(&pe, cps);
    } else if uploaded {
        cert_source.expand_partial_paths(&pe, cps);
    }

    let certs = cert_source.cert_rows();
    let paths = cert_source.path_rows();

    let mut target_paths = None;
    if let Some((name, bytes)) = &request.paths_for_target {
        // maybe_pem rather than candidate_certs_in: this asks about one certificate, so a bundle has no
        // reading here that is not a guess at which member was meant.
        match maybe_pem(bytes).and_then(|der| parse_cert(&der, name)) {
            Ok(target) => {
                target_paths =
                    Some(cert_source.paths_for_target(&target, cps.get_time_of_interest()))
            }
            Err(e) => out.push(err(format!(
                "Failed to parse {name} as a certificate: {e:?}"
            ))),
        }
    }

    Ok((
        Inspected {
            report: InspectReport {
                anchors,
                certs,
                paths,
                target_paths,
            },
            certs: cert_source,
            anchors: anchor_source,
        },
        out,
    ))
}

/// Validates every certificate in `ees` against an environment prepared by [`prepare_validation`].
/// This is the per-target work that reruns on each Validate click: it builds and validates the
/// path(s) for each target but does not rebuild the environment or rediscover partial paths. Returns
/// a report per target that reached path building, plus displayable notes.
pub fn validate_prepared(
    prepared: &PreparedValidation,
    cps: &CertificationPathSettings,
    ees: &[(String, Vec<u8>)],
    validate_all: bool,
) -> (Vec<TargetReport>, Vec<ResultLine>) {
    let (reports, out, _) = validate_prepared_retaining(prepared, cps, ees, validate_all, false);
    (reports, out)
}

// Re-exported rather than defined here: `pittv3_lib::std_utils` retains the same type, so an export
// written against it works with a run this crate prepared and validated or with one the lower crate
// carried out end to end. Kept in this module's namespace because that is where callers already
// reach for it.
pub use pittv3_lib::retained::RetainedPath;

/// As [`validate_prepared`], additionally returning each validated path when `retain` is set, so a
/// frontend can export the artifacts behind a result without validating a second time.
///
/// Validating again to produce an export would describe a *different* run: revocation data moves,
/// and a responder asked twice can answer twice. An export is worth having precisely because it
/// accounts for the result on screen, so the material has to come from that run or not at all.
pub fn validate_prepared_retaining(
    prepared: &PreparedValidation,
    cps: &CertificationPathSettings,
    ees: &[(String, Vec<u8>)],
    validate_all: bool,
    retain: bool,
) -> (Vec<TargetReport>, Vec<ResultLine>, Vec<RetainedPath>) {
    let mut out = vec![];
    let mut reports = vec![];
    let mut retained = vec![];
    for (name, bytes) in ees {
        let sink = retain.then_some(&mut retained);
        let (report, lines) = validate_target(
            &prepared.pe,
            cps,
            name,
            bytes,
            validate_all,
            &prepared.ocsp,
            sink,
        );
        out.extend(lines);
        if let Some(r) = report {
            reports.push(r);
        }
    }
    (reports, out, retained)
}

/// As [`validate_prepared_retaining`], fetching through `fetcher` the AIA and SIA URIs a target
/// that is not yet settled leads to, and building again through what comes back.
///
/// What is fetched is added to `prepared`'s certificate source, with the partial paths through it
/// found, so it serves every later target and every later run against this preparation. Each target
/// is a run of its own, and certval does not fetch a URI twice within a run but does across runs;
/// a fetcher that should not is one that remembers what it fetched.
///
/// When anything was added, [`PreparedValidation::built_graph`] is serialized again from the source
/// as it now stands, whether or not preparation built one: the pool is no longer the store it was
/// prepared from, and an export has to carry what was fetched for a replay to build the same paths.
///
/// **Revocation is not checked here, whatever `cps` says.** This is the pass that finds paths, and
/// both tiers retrieve revocation data only after it, for the paths it found, then validate again
/// under the caller's settings. Checked here, every path would end "revocation status not
/// determined", which certval does not count as settled, so a run that needed one fetch kept
/// fetching until its budget ran out (64 fetches and 167 certificates for one ECA target on
/// 2026-12-21, against 1 fetch with revocation off). The reports this returns therefore say
/// nothing about revocation.
pub async fn validate_prepared_fetching(
    prepared: &mut PreparedValidation,
    cps: &CertificationPathSettings,
    ees: &[(String, Vec<u8>)],
    validate_all: bool,
    retain: bool,
    fetcher: &mut impl CertificateFetcher,
) -> (Vec<TargetReport>, Vec<ResultLine>, Vec<RetainedPath>) {
    let mut cps = cps.clone();
    cps.set_check_revocation_status(false);
    let cps = &cps;
    let pool_size = |pe: &PkiEnvironment| pe.certificate_source().map_or(0, CertSource::len);
    let pool_before = pool_size(&prepared.pe);
    let mut out = vec![];
    let mut reports = vec![];
    let mut retained = vec![];
    for (name, bytes) in ees {
        let sink = retain.then_some(&mut retained);
        let (report, lines) = validate_target_fetching(
            &mut prepared.pe,
            cps,
            name,
            bytes,
            validate_all,
            &prepared.ocsp,
            sink,
            fetcher,
        )
        .await;
        out.extend(lines);
        if let Some(r) = report {
            reports.push(r);
        }
    }
    if pool_size(&prepared.pe) > pool_before {
        if let Some(source) = prepared.pe.certificate_source() {
            prepared.built_graph = source.serialize(CertificationPathBuilderFormats::Cbor).ok();
        }
    }
    (reports, out, retained)
}

/// Reports a target for which the builder produced no candidate path, carrying the diagnosis of
/// why. The environment is queried here rather than at display time because it holds the trust
/// material the run actually used, which is the thing the answer turns on.
///
/// Chasing is reported as unavailable (`None`), which leaves AIA and SIA retrieval out of the hints.
/// The browser does chase, through a service's relay, but whether a run could chase depends on the
/// deployment (a page served without a service has no relay) and on its settings, neither of which
/// this layer sees, so it does not propose an option the deployment may lack or describe a chase
/// that may not have run.
fn no_paths_report(
    pe: &PkiEnvironment,
    target: &PDVCertificate,
    toi: TimeOfInterest,
    ee_name: &str,
    target_summary: CertSummary,
) -> TargetReport {
    TargetReport {
        name: ee_name.to_string(),
        target: Some(target_summary),
        status: TargetReport::compute_status(&[], false),
        paths: vec![],
        no_paths_hints: NoPathsContext::collect(pe, target, toi, None).hints(),
        error: None,
    }
}

/// Reports a target for which no certification path exists because of the target itself rather than
/// the material available to build with: the file was not a certificate, or the certificate was
/// refused before any path was built.
///
/// No path was built, so none is reported and none is counted. The reason rides on the target,
/// which is the only thing there is. Reporting it as a one-certificate path instead put an entry in
/// the path list that was never a path, and the totals -- which count that list -- counted it, so a
/// run over a folder of expired certificates reported paths it had never found.
///
/// A file that could not be read at all is reported rather than dropped: dropping it made a run
/// report fewer targets than the folder holds, leaving a user comparing the two counts nothing to
/// reconcile them with.
fn no_path_reason_report(
    ee_name: &str,
    target: Option<CertSummary>,
    status: TargetStatus,
    reason: String,
) -> TargetReport {
    TargetReport {
        name: ee_name.to_string(),
        target,
        status,
        paths: vec![],
        no_paths_hints: vec![],
        error: Some(reason),
    }
}

/// Fills `path`'s OCSP slots from the responses retrieved for this run.
///
/// certval indexes those slots by position -- the intermediates from the one the trust anchor
/// issued, then the target -- and identifies what a response is about by the certificate and its
/// issuer. This is the translation between the two, and it has to be redone for each path, since a
/// certificate can sit at a different position on each one and under a different issuer.
///
/// A slot already holding a response is left alone: a caller that stapled something itself meant it.
fn staple_ocsp(path: &mut CertificationPath, ocsp: &OcspResponses) {
    let found: Vec<Option<Vec<u8>>> = {
        let chain: Vec<&PDVCertificate> = path
            .intermediates
            .iter()
            .chain(core::iter::once(&path.target))
            .collect();
        chain
            .iter()
            .enumerate()
            .map(|(pos, cert)| {
                let issuer: &dyn SubjectNameAndKey = match pos {
                    0 => path.trust_anchor.decoded(),
                    _ => chain[pos - 1].as_ref(),
                };
                ocsp.get(cert, issuer)
            })
            .collect()
    };

    for (slot, response) in path.ocsp_responses.iter_mut().zip(found) {
        if slot.is_none() && response.is_some() {
            *slot = response;
        }
    }
}

/// Staples the run's OCSP responses into each path just before certval validates it, and notes the
/// moment it did.
///
/// [`BuildAndValidate`] calls the stapler immediately before validating a path and the observer
/// immediately after, and without `std` times nothing itself (there is no clock). The time between
/// the two is the time spent stapling, validating and checking revocation, which is what a path's
/// duration has always reported here.
struct OcspStapler<'a> {
    ocsp: &'a OcspResponses,
    path_start: &'a Cell<Instant>,
}

impl Stapler for OcspStapler<'_> {
    fn staple(&mut self, path: &mut CertificationPath) {
        self.path_start.set(Instant::now());
        if !self.ocsp.is_empty() {
            staple_ocsp(path, self.ocsp);
        }
    }
}

/// What [`validate_target`] records of a run: a line and a [`PathReport`] for each path validated,
/// the path itself when retaining, and why the target ended up with no path, if it did.
struct TargetReporter<'a> {
    path_start: &'a Cell<Instant>,
    retain: Option<&'a mut Vec<RetainedPath>>,
    ee_name: &'a str,
    out: Vec<ResultLine>,
    path_reports: Vec<PathReport>,
    valid: usize,
    invalid: usize,
    no_paths: Option<String>,
    rejected: Option<String>,
}

impl<'a> TargetReporter<'a> {
    fn new(
        path_start: &'a Cell<Instant>,
        retain: Option<&'a mut Vec<RetainedPath>>,
        ee_name: &'a str,
        target: &PDVCertificate,
    ) -> Self {
        TargetReporter {
            path_start,
            retain,
            ee_name,
            out: vec![info(format!(
                "Building and validating path(s) for {} ({})",
                ee_name,
                target.decoded().tbs_certificate().subject()
            ))],
            path_reports: vec![],
            valid: 0,
            invalid: 0,
            no_paths: None,
            rejected: None,
        }
    }
}

// The run that fetches reports through the asynchronous observer, and records nothing differently.
// `no_paths` may be reported on a pass before a fetch let a later pass find paths; it is read only
// when no path was ever reported, so a stale one says nothing.
impl BuildObserver for TargetReporter<'_> {
    async fn path(&mut self, pe: &PkiEnvironment, record: &PathRecord<'_>) {
        LocalBuildObserver::path(self, pe, record);
    }

    fn no_paths(&mut self, pe: &PkiEnvironment, target: usize, error: Option<&Error>) {
        LocalBuildObserver::no_paths(self, pe, target, error);
    }

    fn rejected(&mut self, target: usize, error: &Error) {
        LocalBuildObserver::rejected(self, target, error);
    }
}

impl LocalBuildObserver for TargetReporter<'_> {
    fn path(&mut self, _pe: &PkiEnvironment, record: &PathRecord<'_>) {
        let duration_ms = record
            .duration
            .unwrap_or_else(|| self.path_start.get().elapsed())
            .as_millis() as u64;
        self.path_reports.push(PathReport::from_path_results(
            record.path,
            record.results,
            record.outcome.as_ref().err(),
            duration_ms,
        ));
        // Kept for a later export, with the settings this path was actually judged under rather than
        // the run's -- `record.cps` carries the RFC 5937 trust anchor constraints folded in, and a
        // manifest reporting the run's settings would name inputs the path was not validated
        // against. Paths that failed are kept too: a failure is the case someone most wants the
        // material for.
        if let Some(retained) = self.retain.as_deref_mut() {
            retained.push(RetainedPath {
                target_name: self.ee_name.to_string(),
                path: record.path.clone(),
                cps: record.cps.clone(),
                cpr: record.results.clone(),
                duration_ms,
            });
        }
        let cert_count = record.path.intermediates.len() + 2;
        match record.outcome {
            Ok(_) => {
                self.valid += 1;
                self.out.push(ok(format!(
                    "Path {} ({} certificates): VALID",
                    record.index + 1,
                    cert_count
                )));
            }
            Err(e) => {
                self.invalid += 1;
                self.out.push(err(format!(
                    "Path {} ({} certificates): INVALID with {e:?}",
                    record.index + 1,
                    cert_count
                )));
            }
        }
    }

    fn no_paths(&mut self, _pe: &PkiEnvironment, _target: usize, error: Option<&Error>) {
        self.no_paths = Some(match error {
            Some(e) => format!("Failed to find certification paths: {e:?}"),
            None => "No certification paths found".to_string(),
        });
    }

    // A check failed while building the path (e.g. the target is not valid at the time of interest)
    // -- a rejection of the certificate, not an absence of candidate issuers -- so it is reported as
    // an invalid target carrying the reason rather than as the neutral "no paths found", which reads
    // like a store or configuration problem.
    fn rejected(&mut self, _target: usize, error: &Error) {
        self.rejected = Some(match error {
            Error::PathValidation(pvs) => format!("{pvs:?}"),
            other => format!("{other:?}"),
        });
    }
}

/// Reads a target for [`validate_target`] and [`validate_target_fetching`], or says why it could
/// not be read.
fn parse_target(ee_name: &str, ee: &[u8]) -> core::result::Result<PDVCertificate, String> {
    match maybe_pem(ee) {
        Ok(der) => parse_cert(&der, ee_name)
            .map_err(|e| format!("Failed to parse certificate {ee_name}: {e:?}")),
        Err(_) => Err(format!(
            "Failed to parse {ee_name}: the file is not DER, PEM or base64"
        )),
    }
}

/// The outcome for a target [`parse_target`] could not read.
fn parse_failure(ee_name: &str, reason: String) -> (Option<TargetReport>, Vec<ResultLine>) {
    (
        Some(no_path_reason_report(
            ee_name,
            None,
            TargetStatus::ParseError,
            reason.clone(),
        )),
        vec![err(reason)],
    )
}

/// The [`StopAt`] that `validate_all` asks for.
fn stop_at(validate_all: bool) -> StopAt {
    match validate_all {
        true => StopAt::Exhausted,
        false => StopAt::FirstValid,
    }
}

/// Turns what `reporter` recorded of a run over `target` into the target's report and notes, for
/// [`validate_target`] and [`validate_target_fetching`].
fn finish_target(
    pe: &PkiEnvironment,
    cps: &CertificationPathSettings,
    ee_name: &str,
    target: &PDVCertificate,
    reporter: TargetReporter<'_>,
) -> (Option<TargetReport>, Vec<ResultLine>) {
    let TargetReporter {
        mut out,
        path_reports,
        valid,
        invalid,
        no_paths,
        rejected,
        ..
    } = reporter;
    let target_summary = CertSummary::from_cert(target);

    if let Some(reason) = rejected {
        out.push(err(format!(
            "{ee_name}: certificate rejected during path building — {reason}"
        )));
        return (
            Some(no_path_reason_report(
                ee_name,
                Some(target_summary),
                TargetStatus::Invalid,
                reason,
            )),
            out,
        );
    }
    if path_reports.is_empty() {
        out.push(err(
            no_paths.unwrap_or_else(|| "No certification paths found".to_string())
        ));
        let report = no_paths_report(
            pe,
            target,
            cps.get_time_of_interest(),
            ee_name,
            target_summary,
        );
        out.extend(report.no_paths_hints.iter().map(|h| err(h.clone())));
        return (Some(report), out);
    }

    let summary = format!(
        "{} path(s) considered: {} valid, {} invalid",
        valid + invalid,
        valid,
        invalid
    );
    if valid > 0 {
        out.push(ok(summary));
    } else {
        out.push(err(summary));
    }

    let status = TargetReport::compute_status(&path_reports, true);
    (
        Some(TargetReport {
            name: ee_name.to_string(),
            target: Some(target_summary),
            status,
            paths: path_reports,
            no_paths_hints: vec![],
            error: None,
        }),
        out,
    )
}

/// Builds and validates certification path(s) for a single target certificate against a fully
/// prepared [`PkiEnvironment`](certval::PkiEnvironment), returning a structured report for the
/// target (absent when the certificate could not be parsed) along with displayable notes.
///
/// certval's [`BuildAndValidate::run_local`] builds, folds in trust anchor constraints, validates,
/// checks revocation and decides when the target is settled -- at the first path that validates or
/// finds the target revoked, or after every path when `validate_all` is set -- by the same rules the
/// desktop and command line runs follow; this records what it reports.
///
/// Revocation status is determined for a path that otherwise validates, when the settings ask for
/// it, from data the caller has already supplied: revocation data stapled into the path and any
/// CRL source registered in the environment. Nothing is fetched here. A path whose status cannot be
/// determined from that data comes back as `RevocationStatusNotDetermined`, which the target rollup
/// reports as valid-except-revocation-undetermined rather than as an outright failure
fn validate_target(
    pe: &PkiEnvironment,
    cps: &CertificationPathSettings,
    ee_name: &str,
    ee: &[u8],
    validate_all: bool,
    ocsp: &OcspResponses,
    retain: Option<&mut Vec<RetainedPath>>,
) -> (Option<TargetReport>, Vec<ResultLine>) {
    let target = match parse_target(ee_name, ee) {
        Ok(target) => target,
        Err(reason) => return parse_failure(ee_name, reason),
    };

    let path_start = Cell::new(Instant::now());
    let mut stapler = OcspStapler {
        ocsp,
        path_start: &path_start,
    };
    let mut reporter = TargetReporter::new(&path_start, retain, ee_name, &target);
    BuildAndValidate::new(cps.clone(), stop_at(validate_all)).run_local(
        pe,
        core::slice::from_ref(&target),
        &mut stapler,
        &mut reporter,
    );
    finish_target(pe, cps, ee_name, &target, reporter)
}

/// As [`validate_target`], with certval's [`BuildAndValidate::run`] fetching through `fetcher`
/// whatever AIA and SIA URIs the target and the paths found for it name, for as long as the target
/// is not settled.
///
/// What is fetched joins the certificate source registered on `pe` and stays there, with its
/// partial paths found, so a later run against the same environment builds through it without
/// fetching it again. Revocation data is still only what the caller supplied: without `std`,
/// certval checks it with `check_revocation_local` whether or not it fetches certificates.
#[allow(clippy::too_many_arguments)]
async fn validate_target_fetching(
    pe: &mut PkiEnvironment,
    cps: &CertificationPathSettings,
    ee_name: &str,
    ee: &[u8],
    validate_all: bool,
    ocsp: &OcspResponses,
    retain: Option<&mut Vec<RetainedPath>>,
    fetcher: &mut impl CertificateFetcher,
) -> (Option<TargetReport>, Vec<ResultLine>) {
    let target = match parse_target(ee_name, ee) {
        Ok(target) => target,
        Err(reason) => return parse_failure(ee_name, reason),
    };

    let path_start = Cell::new(Instant::now());
    let mut stapler = OcspStapler {
        ocsp,
        path_start: &path_start,
    };
    let mut reporter = TargetReporter::new(&path_start, retain, ee_name, &target);
    let summary = BuildAndValidate::new(cps.clone(), stop_at(validate_all))
        .run(
            pe,
            core::slice::from_ref(&target),
            &mut stapler,
            &mut reporter,
            fetcher,
        )
        .await;
    if summary.certificates_added > 0 {
        reporter.out.push(info(format!(
            "Retrieved {} certificate(s) by following AIA and SIA URIs",
            summary.certificates_added
        )));
    }
    if let DynamicBuildStop::PoolInvalid(e) = &summary.stop {
        reporter.out.push(err(format!(
            "The certificate pool could not be used after retrieving certificates: {e:?}"
        )));
    }
    finish_target(pe, cps, ee_name, &target, reporter)
}

/// Checks whether a certificate is self-signed, i.e., whether its signature verifies using its
/// own public key, as done for trust anchors from hackathon archives. This mirrors the hackathon
/// compatibility matrices and the CLI --validate-self-signed option, which check self-signed-ness
/// only. Full path validation is deliberately not used here: with the trust anchors loaded into
/// the TA store, validate_path treats a target found in the store as trusted and returns success
/// without verifying the signature, reporting certificates signed with unsupported algorithms as
/// valid.
fn validate_self_signed(pe: &PkiEnvironment, name: &str, der: &[u8]) -> Vec<ResultLine> {
    let mut out = vec![];
    let target = match parse_cert(der, name) {
        Ok(t) => t,
        Err(e) => {
            out.push(err(format!("Failed to parse certificate {name}: {e:?}")));
            return out;
        }
    };
    let outcome = pittv3_lib::self_signed::evaluate(pe, &target);
    let line = pittv3_lib::self_signed::describe(name, &outcome);
    match outcome {
        Ok(true) => out.push(ok(line)),
        _ => out.push(err(line)),
    }
    out
}

/// The largest certificate a hackathon archive entry may inflate to.
///
/// An entry is inflated whole into memory, so without a bound a small archive can expand without
/// limit. The largest certificates in view are Classic McEliece ones, whose biggest public key is
/// about 1.36 MB; SLH-DSA certificates, the largest the archives carry today, run to about 50 KB.
const MAX_ZIP_ENTRY_BYTES: u64 = 2 * 1024 * 1024;

/// The note for an entry skipped for its size.
fn too_large_entry(name: &str) -> String {
    format!(
        "Skipped {name}: it inflates to more than the {} MB allowed for a certificate",
        MAX_ZIP_ENTRY_BYTES / (1024 * 1024)
    )
}

/// Validates the contents of an IETF Hackathon PQC certificates archive in the R5 format, i.e.,
/// artifacts_certs_r5.zip. Entries named `*_ta.der` form the trust anchor store and entries named
/// `*_ee.der` are validated against it; all other entries (private keys, KEM artifacts, etc.) are
/// ignored. The archive is self-contained: built-in stores and uploads are not consulted. Returns
/// a structured report per end entity certificate along with displayable notes (trust anchor
/// self-signed checks are reported as notes).
pub fn validate_hackathon_zip(
    zip_name: &str,
    bytes: Vec<u8>,
    cps: &CertificationPathSettings,
    validate_all: bool,
) -> (Vec<TargetReport>, Vec<ResultLine>) {
    let mut out = vec![];
    let mut reports = vec![];

    let mut archive = match zip::ZipArchive::new(Cursor::new(bytes)) {
        Ok(a) => a,
        Err(e) => {
            return (
                vec![],
                vec![err(format!("Failed to read {zip_name} as a zip file: {e}"))],
            )
        }
    };

    let mut tas: Vec<(String, Vec<u8>)> = vec![];
    let mut ees: Vec<(String, Vec<u8>)> = vec![];
    let mut ignored = 0usize;
    for i in 0..archive.len() {
        let mut entry = match archive.by_index(i) {
            Ok(entry) => entry,
            Err(e) => {
                out.push(err(format!("Failed to read entry {i} in {zip_name}: {e}")));
                continue;
            }
        };
        if entry.is_dir() {
            continue;
        }
        let entry_name = match entry.name() {
            Ok(n) => n,
            Err(e) => {
                out.push(err(format!(
                    "Failed to read the name of entry {i} in {zip_name}: {e}"
                )));
                continue;
            }
        };
        // entries may sit under a top-level folder, e.g., artifacts_certs_r5/<name>_ta.der
        let name = match entry_name.rsplit('/').next() {
            Some(n) => n.to_string(),
            None => continue,
        };
        let is_ta = name.ends_with("_ta.der");
        let is_ee = name.ends_with("_ee.der");
        if !is_ta && !is_ee {
            ignored += 1;
            continue;
        }
        // The declared size turns away an honest oversized entry before inflating anything; the
        // bounded read is what holds against one whose header understates it.
        if entry.size() > MAX_ZIP_ENTRY_BYTES {
            out.push(err(too_large_entry(&name)));
            continue;
        }
        let mut buf = vec![];
        if let Err(e) = (&mut entry)
            .take(MAX_ZIP_ENTRY_BYTES + 1)
            .read_to_end(&mut buf)
        {
            out.push(err(format!("Failed to decompress {name}: {e}")));
            continue;
        }
        if buf.len() as u64 > MAX_ZIP_ENTRY_BYTES {
            out.push(err(too_large_entry(&name)));
            continue;
        }
        if is_ta {
            tas.push((name, buf));
        } else {
            ees.push((name, buf));
        }
    }
    tas.sort();
    ees.sort();

    out.push(info(format!(
        "{zip_name}: {} trust anchor(s), {} end entity certificate(s), {} other entries ignored",
        tas.len(),
        ees.len(),
        ignored
    )));
    if tas.is_empty() {
        out.push(err(format!(
            "No *_ta.der entries found in {zip_name}; expected an archive in the artifacts_certs_r5.zip format"
        )));
        return (reports, out);
    }

    let mut ta_store = TaSource::new();
    for (name, der) in &tas {
        ta_store.push(CertFile {
            filename: name.clone(),
            bytes: der.clone(),
        });
    }

    if let Err(e) = ta_store.initialize() {
        out.push(err(format!("Failed to initialize TA store: {e:?}")));
        return (reports, out);
    }

    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    // The graph and the paths built over it re-present the same CA signatures many times;
    // caching them is sound because a hit means this exact signature already verified under
    // this exact key.
    pe.add_signature_cache(Box::new(DefaultSignatureVerificationCache::new()));
    pe.add_trust_anchor_source(Box::new(ta_store));
    // path building for TA-issued targets happens in the certificate source, so one must be
    // registered even though the R5 format carries no intermediate CA certificates
    let mut cert_source = CertSource::new();
    if let Err(e) = cert_source.initialize(cps) {
        out.push(err(format!("Failed to initialize CA store: {e:?}")));
        return (reports, out);
    }
    pe.set_certificate_source(cert_source);

    // trust anchors are self-signed certificates per the R5 format, so each is checked for
    // self-signed-ness (signature verifies with the certificate's own key)
    for (name, der) in &tas {
        out.extend(validate_self_signed(&pe, name, der));
    }
    for (name, der) in &ees {
        let (report, lines) = validate_target(
            &pe,
            cps,
            name,
            der,
            validate_all,
            &OcspResponses::new(),
            None,
        );
        out.extend(lines);
        if let Some(report) = report {
            reports.push(report);
        }
    }
    (reports, out)
}

#[cfg(test)]
mod inspect_tests {
    use super::*;

    /// A store the command line already inspects in its own tests: two DoD CA certificates and the
    /// three partial paths found over them, under the one anchor those paths terminate at. Taken as
    /// a *baked* store rather than as uploads on purpose — a store carries the partial paths it was
    /// generated with, so listing them exercises the listing itself rather than a rediscovery, and
    /// rediscovery verifies signatures, which needs a crypto backend this crate cannot switch on
    /// (`rsa` is certval's feature and has no passthrough here).
    const CA_STORE: &[u8] = include_bytes!("../../pittv3/tests/examples/pitt_focused.cbor");
    const ANCHOR: &[u8] = include_bytes!("../../pittv3/tests/examples/ta_store_one/root3.der");
    /// Issued by DOD EMAIL CA-59, which is one of the two certificates in the store above, so asking
    /// for the paths that reach it is a question with an answer.
    const TARGET: &[u8] =
        include_bytes!("../../pittv3/tests/examples/end_entities/from_email_CA_59.der");
    /// 2022-01-01, when the anchor, both CA certificates and the end entity were all current.
    /// Without a pin these tests would measure the calendar: a certificate outside the window is
    /// dropped as the store is parsed.
    const WHEN: u64 = 1640995200;

    fn settings() -> CertificationPathSettings {
        let mut cps = CertificationPathSettings::default();
        cps.set_time_of_interest(TimeOfInterest::from_unix_secs(WHEN).unwrap());
        cps
    }

    /// The anchor in the shape a store's trust-anchor half takes, built here rather than committed
    /// as a second fixture: it is a serialized `CertSource` holding the anchors, which is what the
    /// graph cache writes beside a graph and what `TaSource::new_from_cbor` reads.
    fn anchor_store() -> Vec<u8> {
        let mut source = CertSource::new();
        source.push(CertFile {
            filename: "root3.der".to_string(),
            bytes: ANCHOR.to_vec(),
        });
        source
            .serialize(CertificationPathBuilderFormats::Cbor)
            .expect("an anchor should serialize")
    }

    fn inspect_store(
        request: &InspectRequest,
    ) -> core::result::Result<(Inspected, Vec<ResultLine>), Vec<ResultLine>> {
        let ta = anchor_store();
        inspect(
            Some(("pitt_focused", &ta, CA_STORE)),
            &[],
            &[],
            &settings(),
            request,
        )
    }

    fn inspected(request: &InspectRequest) -> (InspectReport, Vec<ResultLine>) {
        let (inspected, notes) = inspect_store(request).expect("the baked store should assemble");
        (inspected.report, notes)
    }

    // --- the material ---------------------------------------------------------------------------

    #[test]
    fn an_inspection_needs_trust_anchors() {
        assert!(
            inspect(None, &[], &[], &settings(), &InspectRequest::default()).is_err(),
            "an inspection with no anchors anywhere should refuse rather than report an empty store"
        );
    }

    #[test]
    fn the_report_describes_the_store_that_was_assembled() {
        let (report, _notes) = inspected(&InspectRequest::default());
        assert_eq!(1, report.anchors.len());
        assert_eq!(2, report.certs.len());
        assert_eq!(2, report.usable());
        assert_eq!(0, report.unusable());
        assert!(
            report.target_paths.is_none(),
            "no target was supplied, which is not the same as a target with no paths"
        );
    }

    // Asking for nothing is no longer a thing a caller can do: the report describes the store
    // whatever the request said, so the view has no empty state of its own to explain.
    #[test]
    fn a_report_arrives_whether_or_not_anything_was_asked_for() {
        let (report, _notes) = inspected(&InspectRequest::default());
        assert!(!report.certs.is_empty());
        assert!(
            !report.paths.is_empty(),
            "the baked store carries partial paths and the report claimed none"
        );
    }

    // --- the rows join on index -------------------------------------------------------------

    #[test]
    fn every_pool_position_gets_a_row_at_its_own_index() {
        let (report, _notes) = inspected(&InspectRequest::default());
        for (i, row) in report.certs.iter().enumerate() {
            assert_eq!(i, row.index);
        }
    }

    #[test]
    fn a_partial_path_names_positions_that_are_in_the_pool() {
        let (report, _notes) = inspected(&InspectRequest::default());
        for path in &report.paths {
            assert!(!path.is_empty(), "a stored path named no certificates");
            for i in &path.indices {
                assert!(
                    *i < report.certs.len(),
                    "path {:?} names index {i}, past the {} the pool holds",
                    path.indices,
                    report.certs.len()
                );
            }
            assert!(
                !path.leaf_ca_skid.is_empty(),
                "a path should name the leaf CA it terminates at"
            );
        }
    }

    // --- asking about a target ------------------------------------------------------------------

    #[test]
    fn a_target_is_answered_with_the_paths_that_reach_it() {
        let (report, notes) = inspected(&InspectRequest {
            paths_for_target: Some(("from_email_CA_59.der".to_string(), TARGET.to_vec())),
        });
        assert!(
            notes.iter().all(|n| n.class != "err"),
            "a real target should not have been refused: {notes:?}"
        );
        let found = report
            .target_paths
            .expect("a target was supplied, so the question should have been answered");
        assert!(
            !found.is_empty(),
            "the store can reach this target and reported no paths to it"
        );
        for path in &found {
            assert!(
                report.paths.iter().any(|p| p.indices == path.indices),
                "a path to the target should be one of the store's own: {:?}",
                path.indices
            );
        }
    }

    #[test]
    fn a_target_that_is_not_a_certificate_is_named_rather_than_answered() {
        let (report, notes) = inspected(&InspectRequest {
            paths_for_target: Some(("junk.der".to_string(), b"not a certificate".to_vec())),
        });
        assert!(
            notes
                .iter()
                .any(|n| n.class == "err" && n.text.contains("junk.der")),
            "a target that will not parse should be said out loud: {notes:?}"
        );
        assert!(
            report.target_paths.is_none(),
            "a target that never parsed was not asked about, so it has no answer"
        );
    }

    // A leaf CA is already a row, so asking about one is filtering the report rather than a second
    // request -- which is what removed the index field this once needed.
    #[test]
    fn the_paths_for_a_leaf_ca_are_reached_by_filtering_the_report() {
        let (report, _notes) = inspected(&InspectRequest::default());
        let leaf = report.paths[0].clone();
        let index = leaf.leaf_ca_indices[0];
        let mine: Vec<_> = report
            .paths
            .iter()
            .filter(|p| p.leaf_ca_indices.contains(&index))
            .collect();
        assert!(!mine.is_empty());
        for path in mine {
            assert_eq!(path.leaf_ca_skid, leaf.leaf_ca_skid);
        }
    }

    // --- what a preparation keeps ----------------------------------------------------------------
    //
    // The graph a run builds used to be discarded one line after it was built: the certificate
    // source is moved into the environment, which offers no way back to it, so every bundle a
    // browser exported said no graph had been built and replayed by rediscovering one. These hold
    // the two halves of the answer -- kept when the run built something, absent when it did not.

    /// Prepares the baked store together with `uploads`, in whichever of the two shapes
    /// `prepare_validation` takes here: the revocation cache parameter exists only when the feature
    /// that gives this crate a cache to hold does.
    fn prepared_with(uploads: &[(String, Vec<u8>)]) -> PreparedValidation {
        let ta = anchor_store();
        let store = Some(("pitt_focused", ta.as_slice(), CA_STORE));
        #[cfg(feature = "revocation")]
        let prepared = prepare_validation(store, &[], uploads, &settings(), None);
        #[cfg(not(feature = "revocation"))]
        let prepared = prepare_validation(store, &[], uploads, &settings());
        prepared.expect("the baked store should prepare").0
    }

    #[test]
    fn a_run_that_built_a_graph_keeps_it() {
        // Uploaded as a CA input, which is what makes the merged pool differ from the store and so
        // what makes preparation discover paths over it rather than read the ones it was given.
        let uploads = vec![("from_email_CA_59.der".to_string(), TARGET.to_vec())];
        let prepared = prepared_with(&uploads);
        let bytes = prepared
            .built_graph()
            .expect("a preparation that discovered paths should keep the graph it built");

        // Read back through the deserializer a store goes through, since that is the whole claim:
        // these bytes are a certificate store, not an internal encoding.
        let read_back = CertSource::new_from_cbor(bytes)
            .expect("the graph a run built should read back as a certificate store");
        assert_eq!(
            3,
            read_back.get_buffers().len(),
            "the graph should hold the store's two certificates and the uploaded one"
        );
    }

    #[test]
    fn a_run_that_built_a_graph_keeps_the_anchors_it_assembled() {
        let uploads = vec![("from_email_CA_59.der".to_string(), TARGET.to_vec())];
        let prepared = prepared_with(&uploads);
        let bytes = prepared
            .built_anchors()
            .expect("a preparation over uploads should keep the anchors it assembled");
        let read_back = TaSource::new_from_cbor(bytes)
            .expect("the anchors a run assembled should read back as a trust anchor store");
        let baked = TaSource::new_from_cbor(&anchor_store()).expect("the baked anchors");
        assert_eq!(
            baked.get_tas().len(),
            read_back.get_tas().len(),
            "with no anchor uploaded, the assembled anchors are the store's"
        );
    }

    #[test]
    fn a_run_over_a_store_alone_builds_no_graph_of_its_own() {
        assert!(
            prepared_with(&[]).built_anchors().is_none(),
            "with nothing uploaded the anchors are the store's as fetched"
        );
        assert!(
            prepared_with(&[]).built_graph().is_none(),
            "with nothing uploaded the pool is the store as fetched, which carries its own partial \
             paths -- a graph here would be a second copy of it"
        );
    }
}

#[cfg(test)]
mod hackathon_zip_tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    /// An entry that inflates past the cap is named in a note and never read into a certificate,
    /// however little it occupies in the archive.
    #[test]
    fn an_entry_too_large_for_a_certificate_is_skipped_and_named() {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("big_ee.der", options).unwrap();
        zip.write_all(&vec![0u8; MAX_ZIP_ENTRY_BYTES as usize + 1])
            .unwrap();
        let bytes = zip.finish().unwrap().into_inner();

        let (reports, notes) = validate_hackathon_zip(
            "bomb.zip",
            bytes,
            &CertificationPathSettings::default(),
            false,
        );
        assert!(reports.is_empty());
        assert!(
            notes
                .iter()
                .any(|n| n.class == "err" && n.text.contains("Skipped big_ee.der")),
            "{notes:?}"
        );
        assert!(
            notes
                .iter()
                .any(|n| n.text.contains("0 end entity certificate(s)")),
            "{notes:?}"
        );
    }
}
