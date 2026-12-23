//! Putting revocation data the caller possesses into a path before it is validated.
//!
//! A [`CertificationPath`] carries one CRL slot and one OCSP response slot per certificate below the
//! anchor, and revocation checking consults those before anything it has to look up or fetch. A
//! [`Stapler`] fills them. It is the only thing a caller of [`BuildAndValidate`] can do to a path
//! before validation: the rest of the path is read-only, so a caller cannot change which path is
//! validated, only what is stapled to it.
//!
//! [`StapledRevocationData`] is the stapler for CRLs and OCSP responses supplied as bytes, which
//! pittv3 offers on its command line and in its GUI.
//!
//! [`BuildAndValidate`]: crate::BuildAndValidate

use alloc::vec::Vec;

#[cfg(feature = "revocation")]
use der::Decode;
#[cfg(feature = "revocation")]
use log::error;
#[cfg(feature = "revocation")]
use x509_cert::certificate::Raw;
#[cfg(feature = "revocation")]
use x509_cert::crl::CertificateList;

use crate::{CertificationPath, TimeOfInterest};

/// Staples revocation data into a path before [`BuildAndValidate`](crate::BuildAndValidate)
/// validates it.
pub trait Stapler {
    /// Fills whatever of `path`'s `crls` and `ocsp_responses` slots this stapler has data for.
    fn staple(&mut self, path: &mut CertificationPath);
}

/// Staples nothing, for a run whose paths carry only the revocation data the builder found.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoStapler;

impl Stapler for NoStapler {
    fn staple(&mut self, _path: &mut CertificationPath) {}
}

/// CRLs and OCSP responses supplied by the caller, stapled into each path at the appropriate
/// positions.
///
/// A CRL is stapled at a position when it is in scope for that position's certificate, by the
/// test CRL processing applies (CRL issuer, distribution points and scope), and current at the time
/// of interest. Where several qualify, the newest by thisUpdate is stapled, the order revocation
/// checking tries CRLs from its sources in. An OCSP response is stapled at a position when one of
/// its `SingleResponse`s answers about that position's certificate, by the `CertID` comparison
/// `covers_certificate` makes, and is current at the time of interest by the same test as a CRL.
/// Where several qualify, the one with the newest thisUpdate is stapled. One response may answer for
/// more than one position. A
/// position that already carries a CRL or a response keeps it, and data that matches no position is
/// stapled nowhere: the path is validated as though it had not been supplied, since it is about some
/// other certificate.
///
/// The inputs are parsed once, by [`new`](Self::new), not once per path. Nothing is stapled without
/// the `revocation` feature, since nothing would read it.
#[derive(Clone, Debug, Default)]
pub struct StapledRevocationData {
    #[cfg(feature = "revocation")]
    crls: Vec<(crate::CrlInfo, Vec<u8>)>,
    #[cfg(feature = "revocation")]
    ocsp_responses: Vec<(Vec<crate::ocsp::SingleResponse>, Vec<u8>)>,
    #[cfg_attr(not(feature = "revocation"), allow(dead_code))]
    time_of_interest: TimeOfInterest,
}

/// An OCSP time as Unix seconds, the form `current` compares and CRL times are kept in.
#[cfg(feature = "revocation")]
fn unix_secs(time: &crate::ocsp::OcspGeneralizedTime) -> u64 {
    time.0.to_unix_duration().as_secs()
}

impl StapledRevocationData {
    /// Reads DER-encoded `crls` and `ocsp_responses` for stapling into paths validated at
    /// `time_of_interest`. One that cannot be read is logged and left out. Without the `revocation`
    /// feature, both are ignored.
    pub fn new(
        crls: &[Vec<u8>],
        ocsp_responses: &[Vec<u8>],
        time_of_interest: TimeOfInterest,
    ) -> Self {
        #[cfg(feature = "revocation")]
        let parsed_crls = {
            let mut parsed = Vec::new();
            for bytes in crls {
                let info = CertificateList::<Raw>::from_der(bytes.as_slice())
                    .map_err(crate::Error::Asn1Error)
                    .and_then(|crl| crate::get_crl_info(&crl));
                match info {
                    Ok(info) => parsed.push((info, bytes.clone())),
                    Err(e) => error!("Failed to read a provided CRL for stapling with {e}"),
                }
            }
            parsed
        };
        #[cfg(not(feature = "revocation"))]
        let _ = crls;

        #[cfg(feature = "revocation")]
        let parsed_responses = {
            let mut parsed = Vec::new();
            for bytes in ocsp_responses {
                match crate::revocation::ocsp_match::single_responses_from_response(
                    bytes.as_slice(),
                ) {
                    Ok(single_responses) => parsed.push((single_responses, bytes.clone())),
                    Err(why) => {
                        error!("Failed to read a provided OCSP response for stapling: {why}")
                    }
                }
            }
            parsed
        };
        #[cfg(not(feature = "revocation"))]
        let _ = ocsp_responses;

        StapledRevocationData {
            #[cfg(feature = "revocation")]
            crls: parsed_crls,
            #[cfg(feature = "revocation")]
            ocsp_responses: parsed_responses,
            time_of_interest,
        }
    }

    /// Whether there is nothing to staple.
    pub fn is_empty(&self) -> bool {
        #[cfg(feature = "revocation")]
        return self.crls.is_empty() && self.ocsp_responses.is_empty();
        #[cfg(not(feature = "revocation"))]
        true
    }

    #[cfg(feature = "revocation")]
    fn staple_crls(&self, path: &mut CertificationPath) {
        let num_certs = path.intermediates.len() + 1;
        for pos in 0..num_certs {
            if path.crls.get(pos).map(|c| c.is_some()).unwrap_or(true) {
                continue;
            }
            let cert = if pos < path.intermediates.len() {
                &path.intermediates[pos]
            } else {
                &path.target
            };
            let found = self
                .crls
                .iter()
                .filter(|(info, _)| self.current(info.this_update, info.next_update))
                .filter(|(info, _)| crate::revocation::crl::crl_covers_cert(cert, info).is_ok())
                .max_by_key(|(info, _)| info.this_update)
                .map(|(_, bytes)| bytes.clone());
            if let Some(bytes) = found {
                path.crls[pos] = Some(bytes);
            }
        }
    }

    /// Whether a CRL or OCSP response with these thisUpdate and nextUpdate values could answer at
    /// the time of interest: issued by then and not yet superseded. One with no nextUpdate is left
    /// for revocation checking to judge against its maximum age.
    #[cfg(feature = "revocation")]
    fn current(&self, this_update: u64, next_update: Option<u64>) -> bool {
        let toi = self.time_of_interest;
        if toi.is_disabled() {
            return true;
        }
        let toi = toi.as_unix_secs();
        this_update <= toi && next_update.is_none_or(|next| toi <= next)
    }

    #[cfg(feature = "revocation")]
    fn staple_ocsp_responses(&self, path: &mut CertificationPath) {
        use crate::{cert_id_match, SubjectNameAndKey};

        let num_certs = path.intermediates.len() + 1;
        for pos in 0..num_certs {
            if path
                .ocsp_responses
                .get(pos)
                .map(|r| r.is_some())
                .unwrap_or(true)
            {
                continue;
            }
            // Position 0 is issued by the trust anchor; every other position by the one before it.
            let cert = if pos < path.intermediates.len() {
                &path.intermediates[pos]
            } else {
                &path.target
            };
            let issuer: &dyn SubjectNameAndKey = if 0 == pos {
                path.trust_anchor.decoded()
            } else {
                path.intermediates[pos - 1].as_ref()
            };
            let serial = cert.decoded().tbs_certificate().serial_number();
            let found = self
                .ocsp_responses
                .iter()
                .filter_map(|(single_responses, bytes)| {
                    single_responses
                        .iter()
                        .filter(|single_response| {
                            self.current(
                                unix_secs(&single_response.this_update),
                                single_response.next_update.as_ref().map(unix_secs),
                            )
                        })
                        .filter(|single_response| {
                            cert_id_match(&single_response.cert_id, serial, issuer)
                        })
                        .map(|single_response| unix_secs(&single_response.this_update))
                        .max()
                        .map(|this_update| (this_update, bytes))
                })
                .max_by_key(|(this_update, _)| *this_update)
                .map(|(_, bytes)| bytes.clone());
            if let Some(bytes) = found {
                path.ocsp_responses[pos] = Some(bytes);
            }
        }
    }
}

impl Stapler for StapledRevocationData {
    fn staple(&mut self, path: &mut CertificationPath) {
        #[cfg(feature = "revocation")]
        {
            self.staple_crls(path);
            self.staple_ocsp_responses(path);
        }
        #[cfg(not(feature = "revocation"))]
        let _ = path;
    }
}
