//! [`HttpCertificateFetcher`], the [`CertificateFetcher`] that retrieves artifacts from remote
//! sources.

#[cfg(feature = "remote")]
use std::collections::BTreeMap;
#[cfg(feature = "remote")]
use std::fs;
#[cfg(feature = "remote")]
use std::time::Duration;

#[cfg(feature = "remote")]
use log::{debug, error, info};

use crate::*;

/// The [`CertificateFetcher`] that retrieves artifacts from remote sources.
///
/// It comes in two forms, and which one is chosen at construction:
///
/// - [`new`](Self::new) keeps everything in memory. Fetched certificates reach only the pool, and
///   the blocklist of URIs not worth retrying lasts as long as the fetcher. Nothing is read from or
///   written to disk, which is what a one-shot validation, or a service that should not write files,
///   wants.
/// - [`with_download_folder`](Self::with_download_folder) also keeps what one run learned for the
///   next. Fetched certificates are saved to the folder; the last-modified map, which lets an
///   unchanged resource be answered from the saved copy, and the blocklist are read from it when the
///   fetcher is created and written back after a fetch that changes them, and the blocklist is read
///   again before every fetch, so entries other writers add to it during a run are kept; and the
///   certificates earlier runs saved there are added to the pool on the first fetch.
///
/// Either form does a complete dynamic build. The folder changes what carries over between runs, not
/// what one run can find.
#[cfg(feature = "remote")]
pub struct HttpCertificateFetcher {
    download_folder: Option<String>,
    last_modified_map: BTreeMap<String, String>,
    blocklist: BTreeMap<String, u64>,
    time_of_interest: TimeOfInterest,
    timeout: Duration,
    max_bytes: u64,
    blocklist_ttl: Duration,
    add_downloaded_certs: bool,
}

#[cfg(feature = "remote")]
impl HttpCertificateFetcher {
    /// Creates a fetcher that keeps everything in memory, taking its time of interest, timeout, size
    /// limit and blocklist lifetime from `cps`.
    pub fn new(cps: &CertificationPathSettings) -> Self {
        HttpCertificateFetcher {
            download_folder: None,
            last_modified_map: BTreeMap::new(),
            blocklist: BTreeMap::new(),
            time_of_interest: cps.get_time_of_interest(),
            timeout: cps.get_aia_timeout(),
            max_bytes: cps.get_max_aia_fetch_bytes(),
            blocklist_ttl: cps.get_uri_blocklist_ttl(),
            add_downloaded_certs: false,
        }
    }

    /// Creates a fetcher that saves to `download_folder` and keeps its state there between runs,
    /// taking the rest of its configuration from `cps` as [`new`](Self::new) does.
    ///
    /// When `add_downloaded_certs` is true, the first fetch also adds the certificates
    /// `download_folder` already holds, so a run starts from what earlier runs fetched. Pass false
    /// when the caller has already read the folder into the pool, since reading it twice adds nothing
    /// and grows the pool for no reason.
    ///
    /// An empty `download_folder` names no folder, and gives the fetcher [`new`](Self::new) would,
    /// whatever `add_downloaded_certs` says.
    pub fn with_download_folder(
        cps: &CertificationPathSettings,
        download_folder: &str,
        add_downloaded_certs: bool,
    ) -> Self {
        if download_folder.is_empty() {
            return Self::new(cps);
        }
        let blocklist_file = uri_blocklist_file(download_folder);
        let blocklist = read_blocklist(&blocklist_file);
        if !blocklist.is_empty() {
            info!(
                "{} URI(s) on the URI blocklist in {blocklist_file} will be skipped until their entries expire",
                blocklist.len()
            );
        }
        HttpCertificateFetcher {
            download_folder: Some(download_folder.to_string()),
            last_modified_map: read_last_modified_map(&last_modified_map_file(download_folder)),
            blocklist,
            add_downloaded_certs,
            ..Self::new(cps)
        }
    }

    /// Adds the certificates the download folder already holds to `cert_source`, once: the first call
    /// does it, when [`with_download_folder`](Self::with_download_folder) was asked to, and every later
    /// call, including the one [`fetch`](CertificateFetcher::fetch) makes, does nothing.
    ///
    /// [`fetch`](CertificateFetcher::fetch) calls this itself. A wrapping fetcher calls it first when
    /// it needs to tell the certificates fetched from the network apart from these, as one mirroring
    /// fetched certificates into a store of its own does.
    pub fn add_downloaded_certs(&mut self, pe: &PkiEnvironment, cert_source: &mut CertSource) {
        if !self.add_downloaded_certs {
            return;
        }
        self.add_downloaded_certs = false;
        let Some(folder) = &self.download_folder else {
            return;
        };
        if let Err(e) = cert_folder_to_vec(pe, folder, cert_source, self.time_of_interest) {
            debug!("Could not read certificates from download folder {folder}: {e:?}");
        }
    }

    /// Writes the last-modified map and the blocklist back to the download folder, each only when a
    /// fetch changed it. Failures are logged rather than returned: losing them costs the next run
    /// some refetching, not this one its result.
    fn save_state(&self, last_modified_map_changed: bool, blocklist_changed: bool) {
        let Some(folder) = &self.download_folder else {
            return;
        };
        let mut saves = vec![];
        if last_modified_map_changed {
            saves.push((
                last_modified_map_file(folder),
                serde_json::to_string(&self.last_modified_map),
            ));
        }
        if blocklist_changed {
            saves.push((
                uri_blocklist_file(folder),
                serde_json::to_string(&self.blocklist),
            ));
        }
        for (file, json) in saves {
            match json {
                Ok(json) => {
                    if let Err(e) = fs::write(&file, json) {
                        error!("Unable to write {file}: {e}");
                    }
                }
                Err(e) => error!("Unable to serialize {file}: {e}"),
            }
        }
    }
}

#[cfg(feature = "remote")]
impl CertificateFetcher for HttpCertificateFetcher {
    async fn fetch(
        &mut self,
        pe: &PkiEnvironment,
        uris: &[String],
        cert_source: &mut CertSource,
    ) -> Result<()> {
        self.add_downloaded_certs(pe, cert_source);
        // Other writers add to the blocklist file between fetches: CRL retrieval records a dead
        // distribution point there. The file holds every entry this copy does, as the last fetch
        // wrote them, so reading it again picks theirs up rather than erasing them on the save.
        if let Some(folder) = &self.download_folder {
            self.blocklist = read_blocklist(&uri_blocklist_file(folder));
        }
        let last_modified_map_as_read = self.last_modified_map.clone();
        let blocklist_as_read = self.blocklist.clone();

        let r = fetch_to_buffer(
            pe,
            uris,
            // `fetch_to_buffer` saves nothing to disk when given no folder.
            self.download_folder.as_deref().unwrap_or_default(),
            cert_source,
            0,
            &mut self.last_modified_map,
            &mut self.blocklist,
            self.time_of_interest,
            self.timeout,
            self.max_bytes,
            self.blocklist_ttl,
        )
        .await;
        self.save_state(
            self.last_modified_map != last_modified_map_as_read,
            self.blocklist != blocklist_as_read,
        );
        r
    }
}
