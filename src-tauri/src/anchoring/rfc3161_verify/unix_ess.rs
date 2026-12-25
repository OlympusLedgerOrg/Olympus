// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Structural checks the Unix OpenSSL CMS verifier does not make (audit
//! A5-P2-1). `CmsContentInfo::verify` checks the signature and the chain, but
//! not that the token names its signer certificate in an ESS
//! `SigningCertificate`/`SigningCertificateV2` attribute (RFC 3161 §2.4.1,
//! RFC 5035), and it accepts SHA-1. The Windows verifier makes both checks;
//! these are the same rules, run before OpenSSL so a token that fails them is
//! refused for that reason.

use cms::cert::x509::attr::{Attribute, Attributes};
use cms::cert::x509::ext::pkix::name::{GeneralName, GeneralNames};
use cms::cert::x509::ext::pkix::SubjectKeyIdentifier;
use cms::cert::x509::serial_number::SerialNumber;
use cms::cert::x509::spki::AlgorithmIdentifierOwned;
use cms::cert::x509::Certificate;
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Sequence};
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::super::AnchorError;

const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const ID_SIGNING_CERTIFICATE_ATTR: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.12");
const ID_SIGNING_CERTIFICATE_V2_ATTR: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const ID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const ID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const ID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const ID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
/// Signature algorithms with SHA-1 built in: sha1WithRSAEncryption,
/// ecdsa-with-SHA1 and dsa-with-sha1.
const SHA1_SIGNATURE_ALGORITHMS: [ObjectIdentifier; 3] = [
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5"),
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.1"),
    ObjectIdentifier::new_unwrap("1.2.840.10040.4.3"),
];

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct SigningCertificate {
    certs: Vec<EssCertId>,
    policies: Option<Any>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct EssCertId {
    cert_hash: OctetString,
    issuer_serial: Option<IssuerSerial>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
    policies: Option<Any>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct EssCertIdV2 {
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    cert_hash: OctetString,
    issuer_serial: Option<IssuerSerial>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct IssuerSerial {
    issuer: GeneralNames,
    serial_number: SerialNumber,
}

/// Refuse a SHA-1 signature, and a token whose single signer does not name
/// its own certificate in an ESS signing-certificate attribute.
/// `token_der` is the CMS `ContentInfo` of the `timeStampToken`.
pub(super) fn verify_signer_profile(token_der: &[u8]) -> Result<(), AnchorError> {
    let token = ContentInfo::from_der(token_der)
        .map_err(|e| AnchorError::Parse(format!("decode CMS timeStampToken: {e}")))?;
    if token.content_type != ID_SIGNED_DATA {
        return Err(AnchorError::Parse(
            "RFC 3161 timeStampToken is not CMS SignedData".to_owned(),
        ));
    }
    let signed_data_der = token
        .content
        .to_der()
        .map_err(|e| AnchorError::Parse(format!("encode CMS SignedData: {e}")))?;
    let signed_data = SignedData::from_der(&signed_data_der)
        .map_err(|e| AnchorError::Parse(format!("decode CMS SignedData: {e}")))?;
    let mut signers = signed_data.signer_infos.0.iter();
    let (Some(signer), None) = (signers.next(), signers.next()) else {
        return Err(AnchorError::Parse(
            "RFC 3161 token must contain exactly one TSA signature".to_owned(),
        ));
    };
    require_null_or_absent_parameters(&signer.digest_alg, "CMS signer digest algorithm")?;
    if signer.digest_alg.oid == ID_SHA1 {
        return Err(AnchorError::Parse(
            "SHA-1 CMS content signatures are not accepted".to_owned(),
        ));
    }
    if SHA1_SIGNATURE_ALGORITHMS.contains(&signer.signature_algorithm.oid) {
        return Err(AnchorError::Parse(
            "SHA-1 CMS signature algorithms are not accepted".to_owned(),
        ));
    }
    let attrs = signer.signed_attrs.as_ref().ok_or_else(|| {
        AnchorError::Parse("RFC 3161 TSA SignerInfo has no signed attributes".to_owned())
    })?;
    let embedded: Vec<&Certificate> = signed_data
        .certificates
        .as_ref()
        .map(|set| {
            set.0
                .iter()
                .filter_map(|choice| match choice {
                    CertificateChoices::Certificate(cert) => Some(cert),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let signer_cert = find_signer_certificate(&embedded, signer)?;
    let signer_cert_der = signer_cert
        .to_der()
        .map_err(|e| AnchorError::Parse(format!("encode TSA signer certificate: {e}")))?;
    verify_signing_certificate_attribute(attrs, signer_cert, &signer_cert_der)
}

/// The embedded certificate the signer identifier names. The token must
/// carry it: without it there is nothing for the ESS hash to bind.
fn find_signer_certificate<'a>(
    embedded: &[&'a Certificate],
    signer: &SignerInfo,
) -> Result<&'a Certificate, AnchorError> {
    let mut matching = Vec::new();
    for cert in embedded {
        let matches = match &signer.sid {
            SignerIdentifier::IssuerAndSerialNumber(identifier) => {
                cert.tbs_certificate.issuer == identifier.issuer
                    && cert.tbs_certificate.serial_number == identifier.serial_number
            }
            SignerIdentifier::SubjectKeyIdentifier(identifier) => cert
                .tbs_certificate
                .get::<SubjectKeyIdentifier>()
                .map_err(|e| {
                    AnchorError::Parse(format!("decode TSA signer SubjectKeyIdentifier: {e}"))
                })?
                .is_some_and(|(_, ski)| ski.0.as_bytes() == identifier.0.as_bytes()),
        };
        if matches {
            matching.push(*cert);
        }
    }
    match matching.as_slice() {
        [cert] => Ok(cert),
        [] => Err(AnchorError::Parse(
            "CMS signer identifier matches no embedded certificate".to_owned(),
        )),
        _ => Err(AnchorError::Parse(
            "CMS signer identifier ambiguously matches multiple certificates".to_owned(),
        )),
    }
}

/// Exactly one of `SigningCertificate` (SHA-1 certificate hash, as RFC 2634
/// defines it) or `SigningCertificateV2` (SHA-256 by default), whose first
/// certificate ID is the signer's certificate.
fn verify_signing_certificate_attribute(
    attrs: &Attributes,
    signer_cert: &Certificate,
    signer_cert_der: &[u8],
) -> Result<(), AnchorError> {
    let v1 = single_attribute(attrs, ID_SIGNING_CERTIFICATE_ATTR, "SigningCertificate")?;
    let v2 = single_attribute(
        attrs,
        ID_SIGNING_CERTIFICATE_V2_ATTR,
        "SigningCertificateV2",
    )?;
    let (label, cert_hash, expected, issuer_serial) =
        match (v1, v2) {
            (Some(_), Some(_)) => {
                return Err(AnchorError::Parse(
                    "CMS signer has both SigningCertificate and SigningCertificateV2".to_owned(),
                ))
            }
            (None, None) => {
                return Err(AnchorError::Parse(
                    "RFC 3161 TSA signer lacks a SigningCertificate identifier".to_owned(),
                ))
            }
            (Some(attribute), None) => {
                let label = "SigningCertificate";
                let signing: SigningCertificate = decode_single_value(attribute, label)?;
                let first = signing.certs.into_iter().next().ok_or_else(|| {
                    AnchorError::Parse(format!("{label} contains no certificate ID"))
                })?;
                let expected = openssl::sha::sha1(signer_cert_der).to_vec();
                (label, first.cert_hash, expected, first.issuer_serial)
            }
            (None, Some(attribute)) => {
                let label = "SigningCertificateV2";
                let signing: SigningCertificateV2 = decode_single_value(attribute, label)?;
                let first = signing.certs.into_iter().next().ok_or_else(|| {
                    AnchorError::Parse(format!("{label} contains no certificate ID"))
                })?;
                if let Some(algorithm) = &first.hash_algorithm {
                    require_null_or_absent_parameters(
                        algorithm,
                        "SigningCertificateV2 hash algorithm",
                    )?;
                }
                let expected = match first.hash_algorithm.as_ref().map(|a| a.oid) {
                    None | Some(ID_SHA256) => Sha256::digest(signer_cert_der).to_vec(),
                    Some(ID_SHA384) => Sha384::digest(signer_cert_der).to_vec(),
                    Some(ID_SHA512) => Sha512::digest(signer_cert_der).to_vec(),
                    Some(ID_SHA1) => openssl::sha::sha1(signer_cert_der).to_vec(),
                    Some(oid) => {
                        return Err(AnchorError::Parse(format!(
                            "unsupported {label} hash algorithm {oid}"
                        )))
                    }
                };
                (label, first.cert_hash, expected, first.issuer_serial)
            }
        };
    if cert_hash.as_bytes() != expected.as_slice() {
        return Err(AnchorError::Parse(format!(
            "{label} does not identify the TSA signer certificate"
        )));
    }
    verify_ess_issuer_serial(issuer_serial.as_ref(), signer_cert, label)
}

fn verify_ess_issuer_serial(
    issuer_serial: Option<&IssuerSerial>,
    signer_cert: &Certificate,
    label: &str,
) -> Result<(), AnchorError> {
    let Some(issuer_serial) = issuer_serial else {
        return Ok(());
    };
    if issuer_serial.serial_number != signer_cert.tbs_certificate.serial_number {
        return Err(AnchorError::Parse(format!(
            "{label} issuerSerial does not match the TSA signer serial number"
        )));
    }
    let names_issuer = issuer_serial.issuer.iter().any(|name| {
        matches!(name, GeneralName::DirectoryName(issuer) if issuer == &signer_cert.tbs_certificate.issuer)
    });
    if !names_issuer {
        return Err(AnchorError::Parse(format!(
            "{label} issuerSerial does not match the TSA signer issuer"
        )));
    }
    Ok(())
}

/// A digest algorithm's parameters must be absent or an ASN.1 NULL, as the
/// Windows verifier requires.
fn require_null_or_absent_parameters(
    algorithm: &AlgorithmIdentifierOwned,
    label: &str,
) -> Result<(), AnchorError> {
    let Some(parameters) = &algorithm.parameters else {
        return Ok(());
    };
    let encoded = parameters
        .to_der()
        .map_err(|e| AnchorError::Parse(format!("encode {label} parameters: {e}")))?;
    if encoded == [0x05, 0x00] {
        Ok(())
    } else {
        Err(AnchorError::Parse(format!(
            "{label} has non-canonical parameters"
        )))
    }
}

fn single_attribute<'a>(
    attrs: &'a Attributes,
    oid: ObjectIdentifier,
    label: &str,
) -> Result<Option<&'a Attribute>, AnchorError> {
    let mut matching = attrs.iter().filter(|attribute| attribute.oid == oid);
    let first = matching.next();
    if matching.next().is_some() {
        return Err(AnchorError::Parse(format!(
            "CMS signed attributes contain duplicate {label} entries"
        )));
    }
    Ok(first)
}

fn decode_single_value<T: for<'a> Decode<'a>>(
    attribute: &Attribute,
    label: &str,
) -> Result<T, AnchorError> {
    let mut values = attribute.values.iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(AnchorError::Parse(format!(
            "CMS {label} attribute must contain exactly one value"
        )));
    };
    let encoded = value
        .to_der()
        .map_err(|e| AnchorError::Parse(format!("encode {label} attribute: {e}")))?;
    T::from_der(&encoded).map_err(|e| AnchorError::Parse(format!("decode {label} attribute: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchoring::test_fixtures::fixture_tsr;
    use cms::cert::x509::attr::Attribute;
    use der::asn1::SetOfVec;
    use x509_tsp::TimeStampResp;

    /// The fixture's `timeStampToken`, decoded for editing.
    fn fixture_signed_data() -> SignedData {
        let fixture = fixture_tsr();
        let response = TimeStampResp::from_der(&fixture).unwrap();
        let token = response.time_stamp_token.unwrap();
        SignedData::from_der(&token.content.to_der().unwrap()).unwrap()
    }

    /// Re-wrap edited `SignedData` as a `timeStampToken`.
    fn token_der(signed_data: &SignedData) -> Vec<u8> {
        ContentInfo {
            content_type: ID_SIGNED_DATA,
            content: Any::from_der(&signed_data.to_der().unwrap()).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    /// Apply `edit` to the fixture's one signer.
    fn with_signer(edit: impl FnOnce(&mut SignerInfo)) -> Vec<u8> {
        let mut signed_data = fixture_signed_data();
        let mut signer = signed_data.signer_infos.0.iter().next().unwrap().clone();
        edit(&mut signer);
        signed_data.signer_infos = cms::signed_data::SignerInfos::try_from(vec![signer]).unwrap();
        token_der(&signed_data)
    }

    fn parse_error(result: Result<(), AnchorError>) -> String {
        match result {
            Err(AnchorError::Parse(message)) => message,
            // No `{:?}` of the result: the panic text names the case only.
            Ok(()) => panic!("expected a parse error, got Ok"),
            Err(_) => panic!("expected a parse error, got another error kind"),
        }
    }

    /// Positive control: the real `openssl ts -reply` fixture names its
    /// signer, so every negative case below fails for its own edit.
    #[test]
    fn the_fixture_names_its_signer_certificate() {
        verify_signer_profile(&token_der(&fixture_signed_data())).unwrap();
    }

    #[test]
    fn a_token_without_a_signing_certificate_attribute_is_refused() {
        let token = with_signer(|signer| {
            let kept: Vec<Attribute> = signer
                .signed_attrs
                .as_ref()
                .unwrap()
                .iter()
                .filter(|a| {
                    a.oid != ID_SIGNING_CERTIFICATE_ATTR && a.oid != ID_SIGNING_CERTIFICATE_V2_ATTR
                })
                .cloned()
                .collect();
            signer.signed_attrs = Some(SetOfVec::try_from(kept).unwrap());
        });
        let message = parse_error(verify_signer_profile(&token));
        assert!(
            message.contains("lacks a SigningCertificate identifier"),
            "{message}"
        );
    }

    /// The attribute must name this signer's certificate: flip one byte of
    /// the hash it carries.
    #[test]
    fn a_signing_certificate_naming_another_certificate_is_refused() {
        let token = with_signer(|signer| {
            let edited: Vec<Attribute> = signer
                .signed_attrs
                .as_ref()
                .unwrap()
                .iter()
                .map(|attribute| {
                    if attribute.oid != ID_SIGNING_CERTIFICATE_ATTR
                        && attribute.oid != ID_SIGNING_CERTIFICATE_V2_ATTR
                    {
                        return attribute.clone();
                    }
                    let mut der = attribute.values.iter().next().unwrap().to_der().unwrap();
                    flip_cert_hash_byte(&mut der, attribute.oid);
                    Attribute {
                        oid: attribute.oid,
                        values: SetOfVec::try_from(vec![Any::from_der(&der).unwrap()]).unwrap(),
                    }
                })
                .collect();
            signer.signed_attrs = Some(SetOfVec::try_from(edited).unwrap());
        });
        let message = parse_error(verify_signer_profile(&token));
        assert!(
            message.contains("does not identify the TSA signer certificate"),
            "{message}"
        );
    }

    /// Re-encode the attribute value with the first certificate hash's last
    /// byte flipped.
    fn flip_cert_hash_byte(der: &mut Vec<u8>, oid: ObjectIdentifier) {
        if oid == ID_SIGNING_CERTIFICATE_ATTR {
            let mut value = SigningCertificate::from_der(der).unwrap();
            let mut hash = value.certs[0].cert_hash.as_bytes().to_vec();
            *hash.last_mut().unwrap() ^= 1;
            value.certs[0].cert_hash = OctetString::new(hash).unwrap();
            *der = value.to_der().unwrap();
        } else {
            let mut value = SigningCertificateV2::from_der(der).unwrap();
            let mut hash = value.certs[0].cert_hash.as_bytes().to_vec();
            *hash.last_mut().unwrap() ^= 1;
            value.certs[0].cert_hash = OctetString::new(hash).unwrap();
            *der = value.to_der().unwrap();
        }
    }

    #[test]
    fn a_sha1_digest_is_refused() {
        let token = with_signer(|signer| signer.digest_alg.oid = ID_SHA1);
        let message = parse_error(verify_signer_profile(&token));
        assert!(
            message.contains("SHA-1 CMS content signatures"),
            "{message}"
        );
    }

    #[test]
    fn a_sha1_signature_algorithm_is_refused() {
        for oid in SHA1_SIGNATURE_ALGORITHMS {
            let token = with_signer(|signer| signer.signature_algorithm.oid = oid);
            let message = parse_error(verify_signer_profile(&token));
            assert!(
                message.contains("SHA-1 CMS signature algorithms"),
                "{oid}: {message}"
            );
        }
    }

    /// A digest algorithm with parameters other than NULL is refused, as on
    /// Windows.
    #[test]
    fn digest_parameters_other_than_null_are_refused() {
        let token = with_signer(|signer| {
            signer.digest_alg.parameters = Some(Any::from_der(&[0x02, 0x01, 0x00]).unwrap());
        });
        let message = parse_error(verify_signer_profile(&token));
        assert!(
            message.contains("digest algorithm has non-canonical parameters"),
            "{message}"
        );
        // NULL parameters are the canonical alternative to absent ones.
        let token = with_signer(|signer| {
            signer.digest_alg.parameters = Some(Any::from_der(&[0x05, 0x00]).unwrap());
        });
        verify_signer_profile(&token).unwrap();
    }

    /// Without its certificate the token gives the ESS hash nothing to bind.
    #[test]
    fn a_token_without_its_signer_certificate_is_refused() {
        let mut signed_data = fixture_signed_data();
        signed_data.certificates = None;
        let message = parse_error(verify_signer_profile(&token_der(&signed_data)));
        assert!(
            message.contains("matches no embedded certificate"),
            "{message}"
        );
    }
}
