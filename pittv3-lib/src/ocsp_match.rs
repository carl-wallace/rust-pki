//! Deciding which certificate an OCSP response answers about.
//!
//! The matching moved to certval with response stapling, so that the stapler, a browser filing a
//! response the user uploaded and a command line run filing one named on its arguments all answer
//! the question the same way. It is re-exported here for the callers that reach it through
//! pittv3-lib; see [`certval::cert_ids_from_response`] and [`certval::covers_certificate`].
#![cfg(feature = "revocation")]

pub use certval::{cert_ids_from_response, covers_certificate};
