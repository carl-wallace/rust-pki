//! Tabbed form for editing [`CertificationPathSettings`](certval::CertificationPathSettings)
//! values via a [`SettingsModel`].
//!
//! [`EditSettings`] is renderer-agnostic and persistence-free: it receives an initial model and
//! reports the edited model through `on_save`, so desktop (file-backed) and web (server- or
//! localStorage-backed) frontends share the form. `EditSettingsFile` (feature `std`) is the
//! desktop wrapper that reads and writes the JSON file the CLI's `-s` argument names.
//!
//! Presentation is defaults-first: each field shows its effective value (the model value or the
//! certval default), editing a field records an override, and Reset to defaults discards all
//! overrides. The revocation tab presents a composed mode selection with the individual settings
//! under an advanced disclosure.
//!
//! The form edits a *store* and does not choose which one: Save writes to it, Revert to Saved
//! re-reads it, and Reset to defaults touches only the form. Which store that is, and any action on
//! the store as a whole -- pointing at another one, deleting it -- belongs to the frontend, whose
//! chrome names it. What the form does own is knowing when it holds edits the store has not seen,
//! which it reports through `on_dirty_change` so the frontend can guard the navigation it owns.
//!
//! Every frontend presents every tab it can act on at all: a browser has no
//! filesystem and, until a fetch relay exists, no way to retrieve CRLs or OCSP responses. Groups it
//! can still author carry a notice saying so rather than being hidden, for two reasons. A user
//! who learned the form in one frontend finds the same tabs in the next, and the settings file is
//! shared across all of them (`pittv3 -s`, the desktop editor, the browser's import/export), so
//! authoring a value that only takes effect elsewhere is a legitimate thing to do. What each
//! frontend can actually act on is declared by [`Capabilities`].

use dioxus::prelude::*;

use certval::{NameConstraintsSettings, OcspNonceSetting};
use x509_cert::ext::pkix::KeyUsages;

use pittv3_lib::time::{time_of_interest_from_secs, MAX_TIME_OF_INTEREST_SECS};

use crate::gui_rows::{datetime_local_to_epoch, epoch_to_datetime_local};
use crate::gui_settings_model::{RevocationMode, SettingsModel};

#[cfg(feature = "std")]
use crate::settings_store::{FileSettingsStore, SettingsStore};
#[cfg(feature = "std")]
use log::error;

/// What the hosting frontend can act on, so the form can present every setting while marking the
/// groups that cannot take effect where it is running.
///
/// This is deliberately a statement about the *environment*, not about a privacy tier or a
/// packaging choice: a browser gains `network` when a fetch relay is available to it, and the
/// hosted variant selecting a different mode is one of the things that can flip that bit. Keeping
/// the form's input in these terms means a tier selector becomes something that *sets*
/// capabilities rather than something the form has to know about.
///
/// [`Default`] is the most restrictive combination — a browser with no relay — so a frontend that
/// says nothing gets accurate notices rather than silently promising more than it can do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// Local filesystem paths are meaningful, so the folders and files settings can take effect
    pub filesystem: bool,
    /// Outbound requests are available, directly or through a relay, so CRLs, OCSP responses and
    /// AIA/SIA certificates can be retrieved
    pub network: bool,
    /// certval was built with revocation support, so revocation settings are honored at all
    pub revocation: bool,
}

impl Capabilities {
    /// Everything available: the desktop and CLI frontends, built with `std` and `remote`
    pub fn desktop() -> Self {
        Self {
            filesystem: true,
            network: true,
            revocation: true,
        }
    }

    /// A browser with no relay: no filesystem and no outbound requests, but certval *is* built
    /// with revocation support, so revocation data supplied alongside the certificates is
    /// processed and only the fetching is missing. That is why this is no longer [`Default`] —
    /// `revocation` is the one bit a browser has without a relay, and reporting it accurately is
    /// what makes the form show "cannot reach a responder" rather than "built without support".
    pub fn browser_local() -> Self {
        Self {
            filesystem: false,
            network: false,
            revocation: true,
        }
    }

    /// A browser working through a relay: still no filesystem, but outbound requests are available
    /// — made by the service on the page's behalf rather than by the page — so the settings that
    /// govern retrieval take effect and the notices that said otherwise should not appear.
    ///
    /// This is what a tier selector sets. It is the same shape as [`desktop`](Self::desktop) minus
    /// the filesystem, which is the honest description: what the browser lacks at that point is
    /// somewhere to read a folder of CRLs from, not a way to reach the network.
    pub fn browser_relayed() -> Self {
        Self {
            filesystem: false,
            network: true,
            revocation: true,
        }
    }
}

/// Explains that a group of settings is recorded but cannot take effect in this frontend. Rendered
/// above the group rather than in place of it — see the module documentation for why the fields
/// stay visible and editable.
#[component]
fn CapabilityNotice(message: String) -> Element {
    rsx! {
        p { class: "hint capability-notice", "{message}" }
    }
}

/// Says, beside a run button, that the run will judge against a pinned time of interest rather than
/// run time, with a button that clears it. Renders nothing when no time is pinned.
///
/// A past time pinned once and forgotten is easy to miss in the row that holds it, and its effect
/// reads as a fault: CRLs and OCSP responses issued after that time are not used, so revocation
/// comes back undetermined with nothing on the run saying why. This puts the time where the run is
/// started, in both frontends.
#[component]
pub fn TimeOfInterestNotice(value: Option<u64>, onclear: EventHandler<()>) -> Element {
    let Some(text) = time_of_interest_notice(value) else {
        return rsx! {};
    };
    rsx! {
        div { class: "controls center-row",
            span { class: "hint capability-notice", "{text}" }
            button {
                r#type: "button",
                title: "Clears the time of interest, so runs judge against the time each one starts. This is the default.",
                onclick: move |_| onclear.call(()),
                "Use now (default)"
            }
        }
    }
}

/// What [`TimeOfInterestNotice`] says for `value`, or `None` when it shows nothing: no time pinned,
/// or one the row already reports as unusable (a run refuses it before starting).
fn time_of_interest_notice(value: Option<u64>) -> Option<String> {
    match value? {
        0 => Some("Validity dates will not be checked: the time of interest is 0.".to_string()),
        secs => time_of_interest_from_secs(secs).ok().map(|toi| {
            format!(
                "Validating as of {toi}, not now. CRLs and OCSP responses issued after that time are not used, so revocation status may be undetermined."
            )
        }),
    }
}

/// Table row for the time of interest: the epoch value, a Now button, and a human-readable picker
/// mirroring it. An empty value clears the override, which means "the time of the run".
///
/// Public because the time of interest is not only a setting: it decides which of a store's
/// certificates are usable, so the views that run against it show it where they are used, in both
/// frontends. `title` is the label's tooltip, for a view that has more to say about where the value
/// is kept.
#[component]
pub fn TimeOfInterestRow(
    value: Option<u64>,
    onchange: EventHandler<Option<u64>>,
    #[props(default)] title: String,
) -> Element {
    let display = value.map(|v| v.to_string()).unwrap_or_default();
    // What a refused entry is told. A value certval cannot take is not accepted and turned into
    // something else, so the box has to say why it did not take what was typed.
    let mut refused = use_signal(String::new);
    // Empty while the value is absent or disabled (0), so the picker does not claim a time that is
    // not in effect.
    let picker = match value {
        Some(secs) if secs != 0 => epoch_to_datetime_local(secs),
        _ => String::new(),
    };
    rsx! {
        div { title, class: "label-cell",
            label { "Time of interest (Unix epoch, 0 disables): " }
        }
        div { class: "field",
            input {
                                r#type: "number",
                                min: "0",
                                max: "{MAX_TIME_OF_INTEREST_SECS}",
                                value: display,
                                placeholder: "run time",
                                title: "Unix epoch seconds. Leave it blank to judge against now or 0 to disable validity checks, resolved when the run starts.",
                                oninput: move |ev| {
                                    let v = ev.value();
                                    if v.trim().is_empty() {
                                        refused.set(String::new());
                                        onchange.call(None);
                                    } else if let Ok(parsed) = v.trim().parse::<u64>() {
                                        match time_of_interest_from_secs(parsed) {
                                            Ok(_) => {
                                                refused.set(String::new());
                                                onchange.call(Some(parsed));
                                            }
                                            Err(msg) => refused.set(msg),
                                        }
                                    }
                                },
                            }
                            // Clears rather than stamping the current epoch. A stamped "now" stops
                            // being now and nothing on screen distinguishes it from a time chosen
                            // deliberately; pinning an instant is what the picker is for. Absent
                            // already means run time here.
                            button {
                                r#type: "button",
                                title: "Clears the box, which is how now is represented: the time is resolved when the run starts rather than being fixed to this moment.",
                                onclick: move |_| onchange.call(None),
                                "Now"
                            }
                            // onchange fires only on a complete datetime, so it never clobbers a mid-edit epoch
                            input {
                                r#type: "datetime-local",
                                // Seconds only once there is a value to refine: the control yields
                                // nothing at all until every field it shows is filled, so a seconds
                                // field on an empty picker means date and time can both be set and
                                // nothing is committed. Keyed on the value rather than on anything
                                // the control holds mid-edit, which only changes when a value has
                                // been committed; keyed mid-edit, the seconds field would appear
                                // blank the instant a value completed and invalidate it.
                                step: if picker.is_empty() { "60" } else { "1" },
                                title: "Fully specify the time or use the date picker.",
                                value: picker,
                                onchange: move |ev| {
                                    if let Some(secs) = datetime_local_to_epoch(&ev.value()) {
                                        onchange.call(Some(secs));
                                    }
                                },
                            }
            span { class: "hint",
                                if value.is_some() {
                                    "override (UTC)"
                                } else {
                                    "default: the time of the run"
                                }
                            }
            if !refused().is_empty() {
                p { class: "hint capability-notice", "{refused}" }
            }
        }
    }
}

/// Returns true if `s` is plausibly a dotted-decimal OID
fn looks_like_oid(s: &str) -> bool {
    s.contains('.') && s.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Splits a textarea value into trimmed, non-empty lines
fn lines_of(value: &str) -> Vec<String> {
    value
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Joins list values for display in a textarea, one per line
fn lines_join(values: &[String]) -> String {
    values.join("\n")
}

/// Table row with a labeled checkbox showing the effective value of a boolean setting; the hint
/// marks fields carrying an override versus the default.
///
/// `default_note` replaces the bare "default" hint for a field whose unset value does not resolve to
/// certval's default in this frontend. Without it the row would say "default" beside a value certval
/// would not have chosen, which is true of neither reading.
#[component]
fn BoolRow(
    label: &'static str,
    checked: bool,
    overridden: bool,
    #[props(default)] default_note: Option<&'static str>,
    onchange: EventHandler<bool>,
) -> Element {
    rsx! {
        div { class: "label-cell",
            label { "{label}: " }
        }
        div { class: "field",
            input {
                                r#type: "checkbox",
                                checked,
                                onchange: move |ev| onchange.call(ev.checked()),
                            }
            span { class: "hint",
                                if overridden {
                                    "override"
                                } else {
                                    {default_note.unwrap_or("default")}
                                }
                            }
        }
    }
}

/// Table row with a labeled numeric input; an empty value clears the override. `title` is the
/// label's tooltip, for a setting whose label cannot say what it does.
#[component]
fn NumberRow(
    label: &'static str,
    value: Option<u64>,
    placeholder: String,
    onchange: EventHandler<Option<u64>>,
    #[props(default)] title: String,
) -> Element {
    let display = value.map(|v| v.to_string()).unwrap_or_default();
    rsx! {
        div { title, class: "label-cell",
            label { "{label}: " }
        }
        div { class: "field",
            input {
                                r#type: "number",
                                min: "0",
                                value: display,
                                placeholder,
                                oninput: move |ev| {
                                    let v = ev.value();
                                    if v.trim().is_empty() {
                                        onchange.call(None);
                                    } else if let Ok(parsed) = v.trim().parse::<u64>() {
                                        onchange.call(Some(parsed));
                                    }
                                },
                            }
            span { class: "hint",
                                if value.is_some() {
                                    "override"
                                } else {
                                    "default"
                                }
                            }
        }
    }
}

/// Table row with a labeled text input; an empty value clears the override
#[component]
fn SettingTextRow(
    label: &'static str,
    value: Option<String>,
    onchange: EventHandler<Option<String>>,
) -> Element {
    let overridden = value.is_some();
    rsx! {
        div { class: "label-cell",
            label { "{label}: " }
        }
        div { class: "field",
            input {
                                r#type: "text",
                                value: value.unwrap_or_default(),
                                oninput: move |ev| {
                                    let v = ev.value();
                                    if v.is_empty() {
                                        onchange.call(None);
                                    } else {
                                        onchange.call(Some(v));
                                    }
                                },
                            }
            span { class: "hint",
                                if overridden {
                                    "override"
                                } else {
                                    "default"
                                }
                            }
        }
    }
}

/// Editor for a list of dotted-decimal OIDs, one per line, with validation feedback
#[component]
fn OidListEditor(
    label: &'static str,
    value: Option<Vec<String>>,
    onchange: EventHandler<Option<Vec<String>>>,
) -> Element {
    let text = value.as_deref().map(lines_join).unwrap_or_default();
    let invalid: Vec<String> = value
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|o| !looks_like_oid(o))
        .cloned()
        .collect();
    rsx! {
        div { class: "list-editor",
            label { "{label} (one OID per line): " }
            textarea {
                rows: 3,
                value: text,
                oninput: move |ev| {
                    let lines = lines_of(&ev.value());
                    if lines.is_empty() {
                        onchange.call(None);
                    } else {
                        onchange.call(Some(lines));
                    }
                },
            }
            if !invalid.is_empty() {
                p { class: "field-error", "Not dotted-decimal OIDs: {invalid.join(\", \")}" }
            }
        }
    }
}

/// Editor for a list of strings, one per line
#[component]
fn StringListEditor(
    label: &'static str,
    value: Option<Vec<String>>,
    onchange: EventHandler<Option<Vec<String>>>,
) -> Element {
    let text = value.as_deref().map(lines_join).unwrap_or_default();
    rsx! {
        div { class: "list-editor",
            label { "{label} (one per line): " }
            textarea {
                rows: 3,
                value: text,
                oninput: move |ev| {
                    let lines = lines_of(&ev.value());
                    if lines.is_empty() {
                        onchange.call(None);
                    } else {
                        onchange.call(Some(lines));
                    }
                },
            }
        }
    }
}

/// The key usage bits presented by [`KeyUsageEditor`], in display order
const KEY_USAGE_BITS: &[(KeyUsages, &str)] = &[
    (KeyUsages::DigitalSignature, "digitalSignature"),
    (KeyUsages::NonRepudiation, "nonRepudiation"),
    (KeyUsages::KeyEncipherment, "keyEncipherment"),
    (KeyUsages::DataEncipherment, "dataEncipherment"),
    (KeyUsages::KeyAgreement, "keyAgreement"),
    (KeyUsages::KeyCertSign, "keyCertSign"),
    (KeyUsages::CRLSign, "cRLSign"),
    (KeyUsages::EncipherOnly, "encipherOnly"),
    (KeyUsages::DecipherOnly, "decipherOnly"),
];

/// Editor for the target key usage setting as a set of flag checkboxes; clearing every flag
/// clears the override
#[component]
fn KeyUsageEditor(
    value: Option<certval::KeyUsageSettings>,
    onchange: EventHandler<Option<certval::KeyUsageSettings>>,
) -> Element {
    let current = value.unwrap_or_default();
    rsx! {
        div { class: "ku-editor",
            label { "Target key usage: " }
            span { class: "hint",
                if value.is_some() {
                    "override"
                } else {
                    "default (not checked)"
                }
            }
            div { class: "ku-flags",
                for (flag , name) in KEY_USAGE_BITS.iter() {
                    label { class: "ku-flag",
                        input {
                            r#type: "checkbox",
                            checked: current.contains(*flag),
                            onchange: {
                                let flag = *flag;
                                move |ev: FormEvent| {
                                    let mut next = current;
                                    if ev.checked() {
                                        next |= flag;
                                    } else {
                                        next -= flag;
                                    }
                                    if next.is_empty() {
                                        onchange.call(None);
                                    } else {
                                        onchange.call(Some(next));
                                    }
                                }
                            },
                        }
                        "{name}"
                    }
                }
            }
        }
    }
}

/// Name forms presented by [`NameSubtreesEditor`], matching the name forms supported by
/// name-constraints processing
#[derive(Clone, Copy, PartialEq)]
enum NameForm {
    Rfc822,
    Dns,
    Dn,
    Uri,
    IpCidr,
}

const NAME_FORMS: &[(NameForm, &str)] = &[
    (NameForm::Rfc822, "RFC 822 names"),
    (NameForm::Dns, "DNS names"),
    (NameForm::Dn, "Directory names"),
    (NameForm::Uri, "URIs"),
    (NameForm::IpCidr, "IP addresses (CIDR)"),
];

fn subtrees_get(ncs: &NameConstraintsSettings, form: NameForm) -> Vec<String> {
    let v = match form {
        NameForm::Rfc822 => &ncs.rfc822_name,
        NameForm::Dns => &ncs.dns_name,
        NameForm::Dn => &ncs.directory_name,
        NameForm::Uri => &ncs.uniform_resource_identifier,
        NameForm::IpCidr => &ncs.ip_address,
    };
    v.clone().unwrap_or_default()
}

fn subtrees_set(ncs: &mut NameConstraintsSettings, form: NameForm, values: Vec<String>) {
    let slot = match form {
        NameForm::Rfc822 => &mut ncs.rfc822_name,
        NameForm::Dns => &mut ncs.dns_name,
        NameForm::Dn => &mut ncs.directory_name,
        NameForm::Uri => &mut ncs.uniform_resource_identifier,
        NameForm::IpCidr => &mut ncs.ip_address,
    };
    if values.is_empty() {
        *slot = None;
    } else {
        *slot = Some(values);
    }
}

fn subtrees_is_empty(ncs: &NameConstraintsSettings) -> bool {
    ncs.rfc822_name.is_none()
        && ncs.dns_name.is_none()
        && ncs.directory_name.is_none()
        && ncs.uniform_resource_identifier.is_none()
        && ncs.ip_address.is_none()
        && ncs.not_supported.is_none()
}

/// Editor for an initial permitted or excluded subtrees setting: one list per supported name form;
/// clearing every list clears the override
#[component]
fn NameSubtreesEditor(
    label: &'static str,
    value: Option<NameConstraintsSettings>,
    onchange: EventHandler<Option<NameConstraintsSettings>>,
) -> Element {
    let current = value.clone().unwrap_or_default();
    rsx! {
        details { class: "subtrees-editor",
            summary {
                "{label} "
                span { class: "hint",
                    if value.is_some() {
                        "(override)"
                    } else {
                        "(default: unconstrained)"
                    }
                }
            }
            for (form , form_label) in NAME_FORMS.iter() {
                div { class: "list-editor",
                    label { "{form_label} (one per line): " }
                    textarea {
                        rows: 2,
                        value: lines_join(&subtrees_get(&current, *form)),
                        oninput: {
                            let current = current.clone();
                            let form = *form;
                            move |ev: FormEvent| {
                                let mut next = current.clone();
                                subtrees_set(&mut next, form, lines_of(&ev.value()));
                                if subtrees_is_empty(&next) {
                                    onchange.call(None);
                                } else {
                                    onchange.call(Some(next));
                                }
                            }
                        },
                    }
                }
            }
        }
    }
}

/// Tabs presented by [`EditSettings`]
#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingsTab {
    Policy,
    NameConstraints,
    TrustAndPath,
    Target,
    Revocation,
    Fetching,
    Folders,
    Crypto,
}

const TABS: &[(SettingsTab, &str)] = &[
    (SettingsTab::Policy, "Policy"),
    (SettingsTab::NameConstraints, "Name constraints"),
    (SettingsTab::TrustAndPath, "Trust anchors & path"),
    (SettingsTab::Target, "Target"),
    (SettingsTab::Revocation, "Revocation"),
    (SettingsTab::Fetching, "SIA/AIA"),
    (SettingsTab::Folders, "Folders & files"),
    (SettingsTab::Crypto, "Signature verification"),
];

/// An action that would throw away unsaved edits, held while the confirmation is on screen.
///
/// Confirmed inside the form rather than through a dialog toolkit: `rfd` is a desktop dependency and
/// the browser has `window.confirm`, so a shared control is the only way both frontends ask the same
/// question. Navigating away is not here — the sidebar is outside this component, which is what
/// `on_dirty_change` exists for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingDiscard {
    Reset,
    Revert,
}

impl PendingDiscard {
    /// What the confirmation asks.
    fn prompt(self) -> &'static str {
        match self {
            Self::Reset => "Reset every field to its certval default?",
            Self::Revert => "Reload the saved settings?",
        }
    }

    /// The label on the button that goes through with it, naming the action rather than agreeing —
    /// "OK" beside a warning tells the reader nothing about what they are about to do.
    fn confirm_label(self) -> &'static str {
        match self {
            Self::Reset => "Reset",
            Self::Revert => "Revert",
        }
    }
}

/// Whether a tab has anything to offer the frontend showing it.
///
/// Folders and files name paths on a machine the browser has no way to reach, so it is left out
/// there rather than shown with a notice saying it does nothing: a tab that only ever explains its
/// own absence of effect costs a reader more than it tells them. The values are not discarded with
/// it — they stay in the model, so a settings file carrying paths still loads here, keeps them, and
/// hands them back intact to the CLI or the desktop app that can act on them.
///
/// Signature verification is shown only where the frontend supplies its rows, which only the desktop
/// does: the browser can use none of the providers.
fn tab_applies(tab: SettingsTab, caps: &Capabilities, has_crypto_rows: bool) -> bool {
    match tab {
        SettingsTab::Folders => caps.filesystem,
        SettingsTab::Crypto => has_crypto_rows,
        _ => true,
    }
}

/// Renderer-agnostic settings editor over a [`SettingsModel`]. The `on_save` handler receives the
/// edited model; persistence (file, server, browser storage) is the frontend's concern. `caps`
/// declares what this frontend can act on, which drives the per-group notices; it defaults to the
/// most restrictive combination.
#[component]
pub fn EditSettings(
    initial: SettingsModel,
    #[props(default)] caps: Capabilities,
    /// What an *unset* `check_revocation_status` resolves to for the run this frontend will make.
    ///
    /// certval's default is true, but a frontend may resolve an unset value differently: the browser
    /// turns it on only when the run can obtain revocation data, by retrieving it or by being handed
    /// it. Stating the outcome here keeps the form honest without gui-lib re-implementing the rule --
    /// the frontend that owns the rule reports it, and this only displays it. `None` means certval's
    /// default applies, which is the case for the desktop and the CLI.
    #[props(default)]
    revocation_default: Option<bool>,
    /// Rows the frontend adds to the Folders & files tab, rendered inside that tab's grid so they
    /// line up with the rows above them.
    ///
    /// The desktop uses it for settings that are `Pittv3Args` fields rather than
    /// `CertificationPathSettings` keys — a results folder, an error folder, a logging
    /// configuration — and for the actions that maintain those folders. They cannot be *stored*
    /// with the settings above, since this form's file is the CLI's `-s` JSON and must stay that,
    /// but to the person using the app they are folders like the rest and belong beside them.
    /// Nothing here knows what is in them or where the frontend persists them.
    ///
    /// `Option` because `Element` is a `Result` and has no `Default` for the props derive.
    #[props(default)]
    extra_folder_rows: Option<Element>,
    /// The rows of the Signature verification tab, which is shown only when this is supplied.
    ///
    /// Like [`extra_folder_rows`](EditSettingsProps::extra_folder_rows), these are `Pittv3Args`
    /// fields rather than settings-file keys, so the frontend persists them and they take effect
    /// without Save. The desktop supplies one checkbox per crypto provider it was built with.
    #[props(default)]
    extra_crypto_rows: Option<Element>,
    on_save: EventHandler<SettingsModel>,
    /// Asked to re-read the store this frontend is backed by -- the file at the settings path on
    /// the desktop, localStorage in the browser -- and hand it back as a fresh `initial`.
    ///
    /// The handler replaces the model *outside* this component, which is why it is a request rather
    /// than something done here: seeding happens once per mount (see `model` below), so the caller
    /// remounts the form to make the new values take. What it must not do is change *which* store is
    /// being edited: on the desktop that is the settings-file path, and a Revert that silently
    /// repointed it would mean "reload my store" in the browser and "abandon the file I am editing"
    /// on the desktop, from one button with one label.
    on_reload: EventHandler<()>,
    /// Reports whether the form holds edits that are not in the store yet.
    ///
    /// The frontend owns navigation -- a sidebar here, a view signal there -- and neither is
    /// reachable from inside this component, so it cannot guard the one way out of the form that
    /// matters. It reports the state instead and lets each frontend warn in its own idiom.
    on_dirty_change: EventHandler<bool>,
) -> Element {
    // `baseline` is what "unsaved" is measured against; it moves on save, and both start from the
    // same place.
    let mut model = use_signal(|| initial.clone());
    let mut baseline = use_signal(|| initial.clone());
    // Target first, because it carries the time of interest -- the sharp corner of this form. A
    // stale one changes every verdict in a run without changing anything a reader would look at:
    // certificates valid then and expired now still validate, and revocation data published since
    // is refused as not yet valid. Opening here puts it in front of the person before they set
    // anything else. Shown in every frontend, unlike Folders, so no fallback is needed.
    let mut tab = use_signal(|| SettingsTab::Target);
    // Set when a discarding action is asked for while there are unsaved edits, so the confirmation
    // is rendered here rather than through a dialog toolkit neither frontend shares.
    let mut pending = use_signal(|| None::<PendingDiscard>);

    let m = model();
    let mode = m.revocation_mode();
    let dirty = m != baseline();

    // Follow `initial` rather than only its first value. A frontend can repoint this form at a
    // different store without unmounting it -- the desktop's settings-path box does exactly that,
    // per keystroke -- and a form still showing the previous store's values would save them into
    // the new one. `initial` is a prop and so not reactive on its own, hence `use_reactive`.
    //
    // Relying on the caller to force a remount instead was tried and is not enough: it works when
    // the caller replaces the value wholesale, and silently does not when the path is edited in
    // place.
    use_effect(use_reactive!(|initial| {
        model.set(initial.clone());
        baseline.set(initial);
    }));

    // Report on every change rather than only on the edges: the frontend holds a plain bool, and
    // reseeding above replaces `model` without the frontend touching anything, which an
    // edge-triggered report would never mention.
    use_effect(move || on_dirty_change.call(model() != baseline()));

    rsx! {
        div { class: "settings-editor",
            div { class: "tab-bar",
                for (t , label) in TABS.iter().filter(|(t, _)| tab_applies(*t, &caps, extra_crypto_rows.is_some())) {
                    button {
                        r#type: "button",
                        class: if tab() == *t { "tab tab-active" } else { "tab" },
                        onclick: {
                            let t = *t;
                            move |_| tab.set(t)
                        },
                        "{label}"
                    }
                }
            }
            // Not on Signature verification, whose rows are not settings-file fields at all.
            if tab() != SettingsTab::Crypto {
                p { class: "hint",
                    "Fields marked \"default\" are not present in the settings and use certval "
                    "defaults; editing a field records an override."
                }
            }

            // The selected tab's fields, boxed. A tab body is a group in exactly the sense
            // `.panel` exists for, and without the box the fields ran together with the hint above
            // them and the action row below, leaving the tab strip as the only thing marking where
            // the form began. The hint stays outside: it describes the whole form, not this tab.
            div { class: "panel",
            match tab() {
                SettingsTab::Policy => rsx! {
                    div { class: "controls",
                        BoolRow {
                            label: "Require explicit policy",
                            checked: m.initial_explicit_policy_indicator.unwrap_or(false),
                            overridden: m.initial_explicit_policy_indicator.is_some(),
                            onchange: move |v| model.write().initial_explicit_policy_indicator = Some(v),
                        }
                        BoolRow {
                            label: "Inhibit policy mapping",
                            checked: m.initial_policy_mapping_inhibit_indicator.unwrap_or(false),
                            overridden: m.initial_policy_mapping_inhibit_indicator.is_some(),
                            onchange: move |v| model.write().initial_policy_mapping_inhibit_indicator = Some(v),
                        }
                        BoolRow {
                            label: "Inhibit anyPolicy",
                            checked: m.initial_inhibit_any_policy_indicator.unwrap_or(false),
                            overridden: m.initial_inhibit_any_policy_indicator.is_some(),
                            onchange: move |v| model.write().initial_inhibit_any_policy_indicator = Some(v),
                        }
                    }
                    OidListEditor {
                        label: "Policy set",
                        value: m.initial_policy_set.clone(),
                        onchange: move |v| model.write().initial_policy_set = v,
                    }
                },
                SettingsTab::NameConstraints => rsx! {
                    NameSubtreesEditor {
                        label: "Permitted subtrees",
                        value: m.initial_permitted_subtrees.clone(),
                        onchange: move |v| model.write().initial_permitted_subtrees = v,
                    }
                    NameSubtreesEditor {
                        label: "Excluded subtrees",
                        value: m.initial_excluded_subtrees.clone(),
                        onchange: move |v| model.write().initial_excluded_subtrees = v,
                    }
                },
                SettingsTab::TrustAndPath => rsx! {
                    div { class: "controls",
                        BoolRow {
                            label: "Enforce trust anchor constraints (RFC 5937)",
                            checked: m.enforce_trust_anchor_constraints.unwrap_or(false),
                            overridden: m.enforce_trust_anchor_constraints.is_some(),
                            onchange: move |v| model.write().enforce_trust_anchor_constraints = Some(v),
                        }
                        BoolRow {
                            label: "Enforce trust anchor validity",
                            checked: m.enforce_trust_anchor_validity.unwrap_or(true),
                            overridden: m.enforce_trust_anchor_validity.is_some(),
                            onchange: move |v| model.write().enforce_trust_anchor_validity = Some(v),
                        }
                        BoolRow {
                            label: "Require trust anchor store membership",
                            checked: m.require_ta_store.unwrap_or(true),
                            overridden: m.require_ta_store.is_some(),
                            onchange: move |v| model.write().require_ta_store = Some(v),
                        }
                        NumberRow {
                            label: "Path length constraint",
                            value: m.initial_path_length_constraint.map(|v| v as u64),
                            placeholder: "15",
                            onchange: move |v: Option<u64>| {
                                model.write().initial_path_length_constraint = v.map(|v| v.min(255) as u8);
                            },
                        }
                    }
                    OidListEditor {
                        label: "Permitted signature algorithms",
                        value: m.permitted_signature_algorithms.clone(),
                        onchange: move |v| model.write().permitted_signature_algorithms = v,
                    }
                },
                SettingsTab::Target => rsx! {
                    KeyUsageEditor {
                        value: m.target_key_usage,
                        onchange: move |v| model.write().target_key_usage = v,
                    }
                    OidListEditor {
                        label: "Extended key usage",
                        value: m.extended_key_usage.clone(),
                        onchange: move |v| model.write().extended_key_usage = v,
                    }
                    div { class: "controls",
                        BoolRow {
                            label: "Enforce EKU across path",
                            checked: m.extended_key_usage_path.unwrap_or(false),
                            overridden: m.extended_key_usage_path.is_some(),
                            onchange: move |v| model.write().extended_key_usage_path = Some(v),
                        }
                        BoolRow {
                            label: "Forbid self-signed end entities",
                            checked: m.forbid_self_signed_ee.unwrap_or(false),
                            overridden: m.forbid_self_signed_ee.is_some(),
                            onchange: move |v| model.write().forbid_self_signed_ee = Some(v),
                        }
                        TimeOfInterestRow {
                            value: m.time_of_interest,
                            onchange: move |v| model.write().time_of_interest = v,
                        }
                    }
                },
                SettingsTab::Revocation => rsx! {
                    // Two distinct reasons revocation can be inert, reported separately because
                    // the remedies differ: one is how certval was built, the other is whether
                    // anything can reach a responder from here.
                    if !caps.revocation {
                        CapabilityNotice {
                            message: "This frontend was built without revocation support, so these settings are \
                                      recorded in the settings file but not applied to a run here."
                                .to_string(),
                        }
                    } else if !caps.network {
                        CapabilityNotice {
                            message: "Retrieving CRLs and OCSP responses needs outbound network access, which is \
                                      not available here. Revocation data supplied with the certificates is still \
                                      honored; these settings otherwise apply only where the tool can fetch."
                                .to_string(),
                        }
                    }
                    div { class: "radio-group",
                        strong { "Revocation mode: " }
                        for (value , label) in [
                            (RevocationMode::Disabled, "None"),
                            (RevocationMode::CrlOrOcsp, "CRL or OCSP"),
                            (RevocationMode::CrlOnly, "CRL only"),
                            (RevocationMode::OcspOnly, "OCSP only"),
                        ]
                        {
                            label { class: "radio",
                                input {
                                    r#type: "radio",
                                    name: "revocation-mode",
                                    checked: mode == value,
                                    onchange: move |_| model.write().set_revocation_mode(value),
                                }
                                "{label}"
                            }
                        }
                        if mode == RevocationMode::Custom {
                            span { class: "badge badge-undetermined", "Custom" }
                        }
                    }
                    div { class: "radio-group",
                        strong { "OCSP nonce: " }
                        for (value , label) in [
                            (OcspNonceSetting::DoNotSendNonce, "Do not send"),
                            (OcspNonceSetting::SendNonceTolerateMismatchAbsence, "Send, tolerate absence"),
                            (OcspNonceSetting::SendNonceRequireMatch, "Send, require match"),
                        ]
                        {
                            label { class: "radio",
                                input {
                                    r#type: "radio",
                                    name: "ocsp-nonce",
                                    checked: m.ocsp_aia_nonce_setting.unwrap_or(OcspNonceSetting::DoNotSendNonce) == value,
                                    onchange: move |_| model.write().ocsp_aia_nonce_setting = Some(value),
                                }
                                "{label}"
                            }
                        }
                    }
                    details { class: "advanced",
                        summary { "Advanced" }
                        div { class: "controls",
                            BoolRow {
                                label: "Check revocation status (master)",
                                checked: m.check_revocation_status
                                    .unwrap_or(revocation_default.unwrap_or(true)),
                                overridden: m.check_revocation_status.is_some(),
                                // Only when this frontend's unset value disagrees with certval's,
                                // so the ordinary case still reads plainly as "default".
                                default_note: match revocation_default {
                                    Some(false) => {
                                        Some("default — off for this run; tick to check anyway")
                                    }
                                    _ => None,
                                },
                                onchange: move |v| model.write().check_revocation_status = Some(v),
                            }
                            BoolRow {
                                label: "Check CRLs",
                                checked: m.check_crls.unwrap_or(true),
                                overridden: m.check_crls.is_some(),
                                onchange: move |v| model.write().check_crls = Some(v),
                            }
                            BoolRow {
                                label: "Check OCSP from AIA",
                                checked: m.check_ocsp_from_aia.unwrap_or(true),
                                overridden: m.check_ocsp_from_aia.is_some(),
                                onchange: move |v| model.write().check_ocsp_from_aia = Some(v),
                            }
                            BoolRow {
                                label: "Fetch CRLs from HTTP CRL DPs",
                                checked: m.check_crldp_http.unwrap_or(true),
                                overridden: m.check_crldp_http.is_some(),
                                onchange: move |v| model.write().check_crldp_http = Some(v),
                            }
                            NumberRow {
                                label: "Revocation max age (seconds, 0 disables)",
                                value: m.revocation_max_age_secs,
                                placeholder: "0",
                                onchange: move |v| model.write().revocation_max_age_secs = v,
                            }
                            NumberRow {
                                label: "CRL timeout (seconds)",
                                value: m.crl_timeout_secs,
                                placeholder: "60",
                                onchange: move |v| model.write().crl_timeout_secs = v,
                            }
                            NumberRow {
                                label: "OCSP timeout (seconds)",
                                value: m.ocsp_timeout_secs,
                                placeholder: "10",
                                onchange: move |v| model.write().ocsp_timeout_secs = v,
                            }
                        }
                    }
                },
                SettingsTab::Fetching => rsx! {
                    if !caps.network {
                        CapabilityNotice {
                            message: "Chasing AIA and SIA needs outbound network access, which is not available \
                                      here: certificate repositories are served over plain http and send no CORS \
                                      headers, so a browser cannot reach them without a relay. Paths are built \
                                      from the selected store and any uploaded certificates instead."
                                .to_string(),
                        }
                    }
                    div { class: "controls",
                        BoolRow {
                            label: "Retrieve from HTTP AIA and SIA",
                            checked: m.retrieve_from_aia_sia_http.unwrap_or(true),
                            overridden: m.retrieve_from_aia_sia_http.is_some(),
                            onchange: move |v| model.write().retrieve_from_aia_sia_http = Some(v),
                        }
                        NumberRow {
                            label: "Maximum AIA/SIA certificates",
                            value: m.max_aia_sia_certs,
                            placeholder: "2000",
                            onchange: move |v| model.write().max_aia_sia_certs = v,
                        }
                        NumberRow {
                            label: "AIA/SIA fetch timeout (seconds)",
                            value: m.aia_timeout_secs,
                            placeholder: "10",
                            onchange: move |v| model.write().aia_timeout_secs = v,
                        }
                        NumberRow {
                            label: "Failed URI blocklist (seconds)",
                            value: m.uri_blocklist_ttl_secs,
                            placeholder: "3600",
                            title: "A URI that failed to answer (certificate, CRL or OCSP) is skipped until this many seconds have passed, so repeated runs do not wait on it again. Applies to URIs that fail from now on; each listed URI keeps the time it was given. Removing it, or blocklist.json, from the download folder retries it sooner.",
                            onchange: move |v| model.write().uri_blocklist_ttl_secs = v,
                        }
                    }
                },
                SettingsTab::Folders => rsx! {
                    div { class: "controls",
                        SettingTextRow {
                            label: "Trust anchor folder",
                            value: m.trust_anchor_folder.clone(),
                            onchange: move |v| model.write().trust_anchor_folder = v,
                        }
                        SettingTextRow {
                            label: "CA folder",
                            value: m.certification_authority_folder.clone(),
                            onchange: move |v| model.write().certification_authority_folder = v,
                        }
                        SettingTextRow {
                            label: "Download folder",
                            value: m.download_folder.clone(),
                            onchange: move |v| model.write().download_folder = v,
                        }
                        BoolRow {
                            label: "CBOR contains only trust anchors",
                            checked: m.cbor_ta_store.unwrap_or(false),
                            overridden: m.cbor_ta_store.is_some(),
                            onchange: move |v| model.write().cbor_ta_store = Some(v),
                        }
                        // Inside the grid, not after it: a second `.controls` alongside would
                        // measure its own label column and none of the labels would line up.
                        {extra_folder_rows.clone()}
                    }
                },
                SettingsTab::Crypto => rsx! {
                    p { class: "hint",
                        "Verifiers are checked in the order shown until one reaches a verdict. "
                        "These choices take effect at once and are kept with the application, not in "
                        "the settings file, so Save, Revert and Reset do not apply to them."
                    }
                    div { class: "controls", {extra_crypto_rows.clone()} }
                },
            }
            }

            if let Some(p) = pending() {
                div { class: "capability-notice",
                    "{p.prompt()} Unsaved changes will be lost."
                    div { class: "settings-actions",
                        button {
                            r#type: "button",
                            onclick: move |_| {
                                match p {
                                    PendingDiscard::Reset => model.set(SettingsModel::default()),
                                    PendingDiscard::Revert => on_reload.call(()),
                                }
                                pending.set(None);
                            },
                            "{p.confirm_label()}"
                        }
                        button {
                            r#type: "button",
                            onclick: move |_| pending.set(None),
                            "Cancel"
                        }
                    }
                }
            }

            div { class: "settings-actions",
                button {
                    r#type: "button",
                    onclick: move |_| {
                        on_save.call(model());
                        // Optimistic: the frontend owns the write and reports a failure in its own
                        // status line, which stays on screen with the edits still in the form. The
                        // alternative -- plumbing the outcome back -- buys a correct flag for the
                        // case where the user can already see what happened.
                        baseline.set(model());
                    },
                    "Save"
                }
                button {
                    r#type: "button",
                    onclick: move |_| {
                        match dirty {
                            true => pending.set(Some(PendingDiscard::Revert)),
                            false => on_reload.call(()),
                        }
                    },
                    "Revert to Saved"
                }
                button {
                    r#type: "button",
                    onclick: move |_| {
                        match dirty {
                            true => pending.set(Some(PendingDiscard::Reset)),
                            false => model.set(SettingsModel::default()),
                        }
                    },
                    "Reset to defaults"
                }
                if dirty {
                    span { class: "hint", "Unsaved changes" }
                }
            }
        }
    }
}

/// Desktop wrapper for [`EditSettings`] that reads the JSON settings file at `path` into the form
/// and writes the edited settings back on save, preserving settings the form does not cover.
///
/// The file is re-read whenever `path` or `reload_token` changes, and the form follows, so the box
/// naming the file and the values on screen cannot drift apart.
#[cfg(feature = "std")]
#[component]
pub fn EditSettingsFile(
    path: String,
    /// Changed by the caller to ask for the file to be read again when `path` has not moved --
    /// Revert to Saved, or a delete that leaves nothing to read. Any new value will do; the value
    /// itself carries no meaning.
    #[props(default)]
    reload_token: usize,
    /// Passed to [`EditSettings`]; see its documentation.
    #[props(default)]
    extra_folder_rows: Option<Element>,
    /// Passed to [`EditSettings`]; see its documentation.
    #[props(default)]
    extra_crypto_rows: Option<Element>,
    /// Passed to [`EditSettings`]; the caller satisfies it by changing `reload_token`.
    on_reload: EventHandler<()>,
    /// Passed to [`EditSettings`]; see its documentation.
    on_dirty_change: EventHandler<bool>,
) -> Element {
    // Both are props, so neither is reactive on its own; `use_reactive` is what makes a change in
    // either re-read the file. A missing path reads as an empty settings map -- all defaults --
    // which is what makes a half-typed path harmless and a deleted file resolve to defaults.
    let initial = use_memo(use_reactive!(|path, reload_token| {
        let _ = reload_token;
        SettingsModel::from_cps(&FileSettingsStore::new(path).load())
    }));

    // Both outcomes of a save are reported in the same place. Saving used to close the form, which
    // is why only the failure needed saying; now that the form stays put, a save that says nothing
    // is indistinguishable from a click that missed.
    let mut status = use_signal(String::new);

    let save_path = path.clone();
    let on_save = move |edited: SettingsModel| {
        let store = FileSettingsStore::new(save_path.clone());
        // start from the stored contents so settings not surfaced in the form are preserved
        let mut cps = store.load();
        // Nothing is written when the edits cannot be applied: the file keeps what it had and the
        // edits stay in the form, the same way a failed write is handled below.
        if let Err(e) = edited.apply(&mut cps) {
            error!("{e}");
            status.set(e);
            return;
        }
        if let Err(e) = store.save(&cps) {
            error!("{e}");
            // the edits stay in the form rather than being lost with the file they could not reach
            status.set(e);
            return;
        }
        status.set("Settings saved".to_string());
    };

    rsx! {
        if !status().is_empty() {
            p { class: "capability-notice", "{status}" }
        }
        EditSettings {
            initial: initial(),
            caps: Capabilities::desktop(),
            extra_folder_rows,
            extra_crypto_rows,
            on_save,
            on_reload,
            on_dirty_change,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing is said when no time is pinned, which is run time and the default.
    #[test]
    fn no_notice_without_a_pinned_time() {
        assert_eq!(time_of_interest_notice(None), None);
    }

    /// A pinned time is named, with the consequence that makes it worth noticing: revocation
    /// information issued after it is not used.
    #[test]
    fn a_pinned_time_is_named_with_its_effect_on_revocation() {
        // 2026-04-23T00:00:00Z, the date in the report that prompted this.
        let text = time_of_interest_notice(Some(1_776_902_400)).unwrap();
        assert!(text.contains("2026-04-23"), "{text}");
        assert!(text.contains("not now"), "{text}");
        assert!(
            text.contains("revocation status may be undetermined"),
            "{text}"
        );
    }

    /// Zero turns validity checking off rather than naming 1970.
    #[test]
    fn zero_says_validity_is_not_checked() {
        let text = time_of_interest_notice(Some(0)).unwrap();
        assert!(text.contains("will not be checked"), "{text}");
    }

    /// A value no run can use is left to the row, which says why.
    #[test]
    fn an_unusable_value_is_left_to_the_row() {
        assert_eq!(
            time_of_interest_notice(Some(MAX_TIME_OF_INTEREST_SECS + 1)),
            None
        );
    }
}
