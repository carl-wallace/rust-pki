//! Persistence seam for the shared settings form.
//!
//! [`EditSettings`](crate::gui_settings::EditSettings) is deliberately persistence-free: it takes a
//! model in and hands an edited model back. Where those settings live differs per frontend — a JSON
//! file on desktop and the CLI, browser storage in the wasm app, and a server-side session for a
//! hosted variant — so each frontend supplies a [`SettingsStore`].
//!
//! The trait trades in [`CertificationPathSettings`] rather than
//! [`SettingsModel`](crate::gui_settings_model::SettingsModel) on purpose. That type is the format
//! the CLI's `--settings` argument already reads and the desktop editor already writes, so every
//! frontend stores, exports and imports the same artifact instead of inventing a private encoding.
//! Round-tripping through it also preserves settings the form does not surface (`PS_MAX_CRL_FETCH_BYTES`,
//! for instance), which a model-shaped store would silently drop.
//!
//! This module is Dioxus-free.

use certval::CertificationPathSettings;
#[cfg(feature = "std")]
use certval::{PS_RETRIEVE_FROM_AIA_SIA_HTTP, PS_TIME_OF_INTEREST};
#[cfg(feature = "std")]
use pittv3_lib::time::time_of_interest_from_secs;

/// The settings a frontend may offer beside a run rather than only on the settings form.
///
/// These are certification path settings, so the settings file is where their value lives and a row
/// next to the run button is a second rendering of one value rather than a second store. Read with
/// [`common_settings`] and written with [`save_common_settings`], which is what keeps the two
/// renderings from disagreeing.
#[cfg(feature = "std")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommonSettings {
    /// Whether a run follows AIA and SIA URIs to fetch issuers its inputs do not hold, or `None`
    /// when the file does not name it
    ///
    /// Unresolved for the same reason as [`Self::time_of_interest`]: certval's default is `true`,
    /// and a caller seeding a control has to be able to tell "the file asks for retrieval" from
    /// "nobody has chosen", or a frontend whose own default is off would come up on.
    pub retrieve_from_aia_sia_http: Option<bool>,
    /// The instant a run judges against, as a Unix epoch, or `None` for run time
    ///
    /// Deliberately not resolved to certval's default. That default under `std` is *now*, a
    /// different answer every time it is asked, so a caller seeding a form field has to be able to
    /// tell "the file says this instant" from "nobody has chosen one" — writing the latter back
    /// would pin the time of interest to whenever the application happened to start.
    ///
    /// Unlike [`Self::retrieve_from_aia_sia_http`], `None` is a value the control can express — an
    /// empty box — so [`save_common_settings`] takes it as authoritative and *removes* the setting.
    /// Treating it as "leave this alone" would make a cleared box impossible to act on: the file
    /// would keep the old instant and the next read would put it straight back.
    pub time_of_interest: Option<u64>,
}

/// The [`CommonSettings`] held by the settings file at `path`.
#[cfg(feature = "std")]
pub fn common_settings(path: &str) -> CommonSettings {
    let cps = FileSettingsStore::new(path).load();
    CommonSettings {
        retrieve_from_aia_sia_http: cps
            .0
            .contains_key(PS_RETRIEVE_FROM_AIA_SIA_HTTP)
            .then(|| cps.get_retrieve_from_aia_sia_http()),
        time_of_interest: cps
            .0
            .contains_key(PS_TIME_OF_INTEREST)
            .then(|| cps.get_time_of_interest().as_unix_secs()),
    }
}

/// Writes `edited` to the settings file at `path`, leaving every other setting as it was.
///
/// Read-modify-write, because [`CertificationPathSettings`] is a map and this owns two of its keys;
/// everything the caller does not name survives the round trip.
///
/// The two fields treat `None` differently, because their controls differ. A checkbox cannot say
/// "unset", so `retrieve_from_aia_sia_http` of `None` leaves that setting as it is and a box the
/// user never touched is not written as though it had been chosen. An empty time box *is* how run
/// time is said, so `time_of_interest` of `None` removes that setting.
///
/// Returns whether anything changed, so a caller can skip asking a form to re-read a file that was
/// not written.
#[cfg(feature = "std")]
pub fn save_common_settings(path: &str, edited: CommonSettings) -> Result<bool, String> {
    let store = FileSettingsStore::new(path);
    let mut cps = store.load();
    let mut changed = false;

    if let Some(retrieve) = edited.retrieve_from_aia_sia_http {
        if !cps.0.contains_key(PS_RETRIEVE_FROM_AIA_SIA_HTTP)
            || cps.get_retrieve_from_aia_sia_http() != retrieve
        {
            cps.set_retrieve_from_aia_sia_http(retrieve);
            changed = true;
        }
    }
    match edited.time_of_interest {
        Some(secs) => {
            let toi = time_of_interest_from_secs(secs)?;
            if !cps.0.contains_key(PS_TIME_OF_INTEREST) || cps.get_time_of_interest() != toi {
                cps.set_time_of_interest(toi);
                changed = true;
            }
        }
        // Removed rather than set to anything: the setting being absent is what run time *is*, and
        // it is the only way a cleared box can survive the next read.
        None => changed |= cps.0.remove(PS_TIME_OF_INTEREST).is_some(),
    }

    match changed {
        true => store.save(&cps).map(|()| true),
        false => Ok(false),
    }
}

/// Where a frontend keeps its settings between runs.
///
/// Implementations are expected to be best-effort: browser storage can be unavailable or full and a
/// file can be unreadable, and in neither case should the form refuse to open. `load` therefore
/// falls back to the certval defaults rather than reporting an error, and `save` reports failure
/// only so the frontend can surface a status line.
pub trait SettingsStore {
    /// Reads the stored settings, yielding the certval defaults when nothing is stored yet or the
    /// stored value cannot be read.
    fn load(&self) -> CertificationPathSettings;

    /// Writes settings back to the store, returning a human-readable message on failure.
    fn save(&self, cps: &CertificationPathSettings) -> Result<(), String>;
}

/// The application's home directory, `.pittv3` beneath the user's home, created if absent. None
/// when there is no home directory to work from.
#[cfg(feature = "std")]
pub fn app_home() -> Option<std::path::PathBuf> {
    let app_home = home::home_dir()?.join(".pittv3");
    if !app_home.exists() {
        let _ = std::fs::create_dir_all(&app_home);
    }
    Some(app_home)
}

/// The default settings file, `settings.json` in [`app_home`].
///
/// Having a default is what lets a file-backed frontend behave like the browser one, where settings
/// are always present because localStorage always answers. Without it the desktop app could only
/// show its settings form once the user had nominated a file, so the same product had settings as
/// *app state* in one frontend and as *a document you open* in the other. The file need not exist:
/// `certval::read_settings` yields an empty settings map for a missing path, which is the same
/// thing as "all defaults".
#[cfg(feature = "std")]
pub fn default_settings_path() -> Option<String> {
    Some(app_home()?.join("settings.json").to_str()?.to_string())
}

/// A saved value if there is a usable one, otherwise the default.
///
/// An empty saved value falls through to the default rather than being taken at face value. That is
/// what a text field holds when it has never been filled in, so treating it as a deliberate "no
/// folder" would deny the default to exactly the first-run case it exists for. The consequence
/// worth knowing: a field the user *clears* is honoured for that run — the run form sends `None` —
/// but the default returns the next time the application starts.
#[cfg(feature = "std")]
pub fn saved_or_default(saved: Option<String>, default: impl FnOnce() -> Option<String>) -> String {
    saved
        .filter(|value| !value.is_empty())
        .or_else(default)
        .unwrap_or_default()
}

/// A folder beneath [`app_home`], created if absent. `None` when there is no home directory, or
/// when the path will not round-trip through a `String` — the argument and settings types the
/// folder feeds are string-typed, so a path that cannot be one is no use here.
#[cfg(feature = "std")]
fn app_home_folder(name: &str) -> Option<String> {
    let folder = app_home()?.join(name);
    if !folder.exists() {
        let _ = std::fs::create_dir_all(&folder);
    }
    Some(folder.to_str()?.to_string())
}

/// Default log4rs configuration file, `log.yaml` in [`app_home`].
///
/// Offered to the Logging Configuration field the way the folder defaults are offered to theirs, so
/// what governs logging is on screen and can be edited or cleared rather than resolved behind the
/// form. Unlike [`default_settings_path`], the file has to exist to mean anything -- log4rs treats
/// a missing configuration as an error, not as "all defaults" -- so the frontend writes it from a
/// template on first use.
#[cfg(feature = "std")]
pub fn default_log_config_path() -> Option<String> {
    Some(app_home()?.join("log.yaml").to_str()?.to_string())
}

/// Default log file, `logs/pittv3.log` in [`app_home`].
///
/// A destination rather than a configuration: `logging_config` names a log4rs file that replaces
/// the built-in setup wholesale, and this is where that setup writes when no such file is given.
/// Offered because a desktop application launched from the Finder has no stdout to fall back on,
/// so without it a run's log existed only in the Results view and went with the process.
#[cfg(feature = "std")]
pub fn default_log_file() -> Option<String> {
    Some(
        std::path::Path::new(&app_home_folder("logs")?)
            .join("pittv3.log")
            .to_str()?
            .to_string(),
    )
}

/// Default folder for CA certificates, `cas` in [`app_home`].
///
/// Dynamic building needs somewhere to put what it fetches, and with nowhere named the run is
/// refused outright — so on a machine that has never been configured, the first thing the
/// application does is decline to work, over a folder no new user could have known to nominate.
/// These defaults exist to answer that.
///
/// **They are offered to the folder fields rather than resolved behind them**, so what the run will
/// use is on screen and can be changed or cleared. That matters most for the arguments that treat
/// the CA folder as an output: `--cleanup` moves or deletes certificates from it and
/// `--mozilla-csv` writes a report into it, and neither should ever act on a location the person
/// running it cannot see.
#[cfg(feature = "std")]
pub fn default_ca_folder() -> Option<String> {
    app_home_folder("cas")
}

/// Default folder for downloaded certificates, `downloads` in [`app_home`]. See
/// [`default_ca_folder`] for why these are offered rather than resolved.
#[cfg(feature = "std")]
pub fn default_download_folder() -> Option<String> {
    app_home_folder("downloads")
}

/// Default folder for material a run set aside, `errors` in [`app_home`].
///
/// The one default here that changes what an action *does* rather than only where it looks. Cleanup
/// deletes what it removes when no error folder is set and moves it when one is, so naming a
/// default makes cleanup non-destructive: an expired intermediate or a superseded CRL ends up in
/// `errors` instead of gone. That matters because neither is always refetchable, and both are
/// exactly what a validation at a past time of interest needs. Failing paths' certificates are
/// written here too.
#[cfg(feature = "std")]
pub fn default_error_folder() -> Option<String> {
    app_home_folder("errors")
}

/// Default CRL index folder, `crls` in [`app_home`]. See [`default_ca_folder`] for why these are
/// offered rather than resolved.
///
/// Naming one also gives a run somewhere to keep the CRLs it fetches: without a folder no
/// `CrlSource` is registered at all, so a CRL retrieved from a distribution point is used for its
/// determination and then dropped, and anything asking the environment for it afterwards — an
/// artifact export, above all — finds nothing.
#[cfg(feature = "std")]
pub fn default_crl_folder() -> Option<String> {
    app_home_folder("crls")
}

/// Resolves a leading `~` in `path` against the user's home directory, returning any other path
/// unchanged.
///
/// Paths reach a GUI by hand at least as often as they do through a file dialog, and a typed
/// `~/settings.json` is not a path the file system understands: `~` is an ordinary directory name
/// to it, so reading such a path yields the defaults for a file that is not there and writing one
/// fails outright for want of a parent directory. A shell expands the tilde before a command line
/// utility ever sees it; a text box has no shell behind it, so the expansion has to happen here.
/// `~user` is left alone, since resolving another user's home directory is a shell feature rather
/// than a file system one.
#[cfg(feature = "std")]
pub fn expand_tilde(path: &str) -> String {
    let Some(after) = path.strip_prefix('~') else {
        return path.to_string();
    };
    let rest = after.trim_start_matches(['/', '\\']);
    if !after.is_empty() && rest.len() == after.len() {
        return path.to_string();
    }
    let Some(home) = home::home_dir() else {
        return path.to_string();
    };
    if rest.is_empty() {
        return home.to_string_lossy().to_string();
    }
    home.join(rest).to_string_lossy().to_string()
}

/// A [`SettingsStore`] backed by a JSON file holding a [`CertificationPathSettings`] — the format
/// the CLI reads via `--settings` and the desktop app has always written.
#[cfg(feature = "std")]
pub struct FileSettingsStore {
    /// Path to the settings JSON, with any leading `~` already resolved
    pub path: String,
}

#[cfg(feature = "std")]
impl FileSettingsStore {
    /// Creates a store over the settings file at `path`, resolving a leading `~` so a path typed
    /// into a text box names the same file a shell would have named
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: expand_tilde(&path.into()),
        }
    }
}

#[cfg(feature = "std")]
impl SettingsStore for FileSettingsStore {
    fn load(&self) -> CertificationPathSettings {
        certval::read_settings(&Some(self.path.clone())).unwrap_or_default()
    }

    fn save(&self, cps: &CertificationPathSettings) -> Result<(), String> {
        use std::io::Write;

        let json =
            serde_json::to_string(cps).map_err(|e| format!("Failed to encode settings: {e}"))?;
        let mut file = std::fs::File::create(&self.path)
            .map_err(|e| format!("Failed to create file to receive settings: {e}"))?;
        file.write_all(json.as_bytes())
            .map_err(|e| format!("Failed to save settings: {e}"))
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    /// A scratch settings path that no other test shares.
    fn scratch(name: &str) -> String {
        std::env::temp_dir()
            .join(format!("pittv3-common-settings-{name}.json"))
            .to_string_lossy()
            .to_string()
    }

    /// The two rows offered beside a run are the same value the settings form edits, so writing one
    /// has to leave the rest of the file alone. `PS_ENFORCE_TRUST_ANCHOR_CONSTRAINTS` stands in for the settings the
    /// form does not surface: round-tripping through the map is what keeps them.
    #[test]
    fn saving_the_common_settings_leaves_every_other_setting_alone() {
        let path = scratch("preserves");
        let _ = std::fs::remove_file(&path);
        let store = FileSettingsStore::new(&path);

        let mut cps = CertificationPathSettings::new();
        cps.set_retrieve_from_aia_sia_http(false);
        cps.set_enforce_trust_anchor_constraints(true);
        store.save(&cps).expect("save");

        assert!(save_common_settings(
            &path,
            CommonSettings {
                retrieve_from_aia_sia_http: Some(true),
                time_of_interest: Some(1_648_039_783),
            }
        )
        .expect("commit"));

        let after = store.load();
        assert!(after.get_retrieve_from_aia_sia_http());
        assert_eq!(after.get_time_of_interest().as_unix_secs(), 1_648_039_783);
        assert!(
            after.get_enforce_trust_anchor_constraints(),
            "a setting the caller did not name survives the round trip"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// A time of interest the user never chose is left out of the file rather than written. certval
    /// resolves an absent one to *now*, so writing what a form happened to open with would pin every
    /// later run -- the command line included -- to whenever the application started.
    #[test]
    fn an_untouched_time_of_interest_is_not_written() {
        let path = scratch("untouched");
        let _ = std::fs::remove_file(&path);
        let store = FileSettingsStore::new(&path);
        store.save(&CertificationPathSettings::new()).expect("save");

        assert_eq!(common_settings(&path).time_of_interest, None);
        assert_eq!(common_settings(&path).retrieve_from_aia_sia_http, None);

        // Nothing chosen on either row: nothing to write, and the file gains neither key. An
        // absent retrieval setting matters as much as an absent time -- certval resolves it to
        // `true`, so writing the resolved value would put a fresh install on the network.
        assert!(!save_common_settings(
            &path,
            CommonSettings {
                retrieve_from_aia_sia_http: None,
                time_of_interest: None,
            }
        )
        .expect("commit"));

        assert!(!store.load().0.contains_key(PS_TIME_OF_INTEREST));
        assert!(!store.load().0.contains_key(PS_RETRIEVE_FROM_AIA_SIA_HTTP));
        assert_eq!(common_settings(&path).time_of_interest, None);
        assert_eq!(common_settings(&path).retrieve_from_aia_sia_http, None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tilde_expands_only_where_a_shell_would() {
        let home = home::home_dir().expect("home directory");
        let home_str = home.to_string_lossy().to_string();

        assert_eq!(
            expand_tilde("~/.pittv3.json"),
            home.join(".pittv3.json").to_string_lossy()
        );
        assert_eq!(expand_tilde("~"), home_str);

        // absolute and relative paths, and another user's home, are the shell's business or
        // nobody's
        assert_eq!(expand_tilde("/etc/pittv3.json"), "/etc/pittv3.json");
        assert_eq!(expand_tilde("settings.json"), "settings.json");
        assert_eq!(
            expand_tilde("~someone/settings.json"),
            "~someone/settings.json"
        );
        // a tilde anywhere but the front is a legitimate file name character
        assert_eq!(
            expand_tilde("backup/~settings.json"),
            "backup/~settings.json"
        );
    }

    /// Deliberately exercised with a stub default rather than the real ones: calling those would
    /// make directories in whoever's home is running the suite.
    #[test]
    fn an_empty_saved_value_falls_through_to_the_default() {
        let default = || Some("/default/cas".to_string());

        assert_eq!(saved_or_default(None, default), "/default/cas");
        assert_eq!(
            saved_or_default(Some(String::new()), default),
            "/default/cas"
        );
        // a saved value wins, and is not second-guessed
        assert_eq!(
            saved_or_default(Some("/chosen".to_string()), default),
            "/chosen"
        );
        // no default to offer is still not an error -- the caller's guard reports it
        assert_eq!(saved_or_default(None, || None), "");
    }

    #[test]
    fn file_store_resolves_a_typed_tilde() {
        let home = home::home_dir().expect("home directory");
        assert_eq!(
            FileSettingsStore::new("~/.pittv3.json").path,
            home.join(".pittv3.json").to_string_lossy()
        );
    }

    #[test]
    fn file_store_round_trips_through_an_expanded_path() {
        let path = std::env::temp_dir().join("pittv3-settings-store-test.json");
        let _ = std::fs::remove_file(&path);

        let store = FileSettingsStore::new(path.to_string_lossy().to_string());
        // a missing file reads as "all defaults" rather than as an error
        assert!(store.load().0.is_empty());

        let mut cps = CertificationPathSettings::new();
        cps.set_check_revocation_status(false);
        store.save(&cps).expect("save");

        assert!(!store.load().get_check_revocation_status());
        let _ = std::fs::remove_file(&path);
    }
}
