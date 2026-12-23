//! Determine if an OCSP response provides status for a certificate.
//!
//! An OCSP response includes `CertID` entries that include the hash of the issuer's name, the hash
//! of the issuer's public key, and the certificate's serial number. Determining if a response
//! covers a certificate means building the identity the responder would have been asked about and
//! comparing.
//!
//! **The comparison is the one validation applies** ([`cert_id_match`]) to a response it
//! processes, so a response filed here is one validation will accept as being about that
//! certificate. It hashes the issuer with the algorithm the response's `CertID` names, SHA-1,
//! SHA-256, SHA-384 or SHA-512; a `CertID` naming any other cannot be matched, which callers report
//! (see [`cert_id_hash_algorithm_supported`](crate::cert_id_hash_algorithm_supported)).
//!
//! Moved here from pittv3-lib, which now re-exports it, when stapling moved into certval.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use der::Decode;
use x509_cert::certificate::Profile;

use crate::ocsp::{BasicOcspResponse, CertId, OcspResponse, OcspResponseStatus, SingleResponse};
use crate::{cert_id_match, PDVCertificate, SubjectNameAndKey};

/// Reads the `CertID`s an OCSP response reports certificate status for, or says why it reports none.
///
/// A responder that will not say anything about a certificate still answers the request:
/// `tryLater`, `unauthorized` and the rest are `OCSPResponseStatus` values carried in a well-formed
/// response, and `successful` is the one that brings a `BasicOCSPResponse` with the per-certificate
/// statuses in it. So the question here is narrower than whether the responder replied.
///
/// Depends only on the bytes: everything it can reject, it rejects without a path or an environment
/// in sight. The `Err` string is written to be shown to a user as-is.
pub fn cert_ids_from_response(bytes: &[u8]) -> core::result::Result<Vec<CertId>, String> {
    let cert_ids = single_responses_from_response(bytes)?
        .into_iter()
        .map(|single_response| single_response.cert_id)
        .collect();
    Ok(cert_ids)
}

/// Reads the `SingleResponse`s of an OCSP response, each a `CertID` with the status reported for
/// it and the window the status is good for, or says why it has none, as
/// [`cert_ids_from_response`] does.
pub(crate) fn single_responses_from_response(
    bytes: &[u8],
) -> core::result::Result<Vec<SingleResponse>, String> {
    let response = OcspResponse::from_der(bytes).map_err(|_| "Not an OCSP response".to_string())?;
    if response.response_status != OcspResponseStatus::Successful {
        return Err(format!(
            "OCSP responder reported {:?}, which carries no certificate status",
            response.response_status
        ));
    }
    let rb = response
        .response_bytes
        .as_ref()
        .ok_or_else(|| "OCSP response carries no response bytes".to_string())?;
    let basic = BasicOcspResponse::from_der(rb.response.as_bytes())
        .map_err(|_| "OCSP response body could not be read".to_string())?;
    let single_responses = basic.tbs_response_data.responses;
    match single_responses.is_empty() {
        true => Err("OCSP response contains no certificate IDs".to_string()),
        false => Ok(single_responses),
    }
}

/// Whether any of `cert_ids`, as read from a response by [`cert_ids_from_response`], identifies
/// `cert` as issued by `issuer`.
pub fn covers_certificate<P: Profile>(
    cert_ids: &[CertId<P>],
    cert: &PDVCertificate,
    issuer: &dyn SubjectNameAndKey,
) -> bool {
    let serial = cert.decoded().tbs_certificate().serial_number();
    cert_ids.iter().any(|id| cert_id_match(id, serial, issuer))
}
