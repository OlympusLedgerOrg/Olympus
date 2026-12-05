// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::anchoring::test_fixtures::{
    fixture_root_ca_pem, fixture_tsr, FIXTURE_GEN_TIME_UNIX_SECS,
};

fn fixture_root_files() -> Vec<Vec<u8>> {
    vec![fixture_root_ca_pem().to_vec()]
}

fn fixture_root_certificate() -> Certificate {
    Certificate::load_pem_chain(fixture_root_ca_pem())
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
}

fn fixture_signer_certificate() -> Certificate {
    let fixture = fixture_tsr();
    let response = TimeStampResp::from_der(&fixture).unwrap();
    let token = response.time_stamp_token.unwrap();
    let signed_data = SignedData::from_der(&token.content.to_der().unwrap()).unwrap();
    signed_data
        .certificates
        .unwrap()
        .0
        .iter()
        .find_map(|choice| match choice {
            CertificateChoices::Certificate(cert)
                if cert.tbs_certificate.subject != cert.tbs_certificate.issuer =>
            {
                Some(cert.clone())
            }
            _ => None,
        })
        .unwrap()
}

#[test]
fn windows_backend_verifies_the_real_timestamp_fixture() {
    let roots = fixture_root_files();
    verify_cms_signature_and_chain(&fixture_tsr(), Some(&roots), FIXTURE_GEN_TIME_UNIX_SECS)
        .unwrap();
}

#[test]
fn windows_backend_requires_operator_pinned_roots() {
    let err = verify_cms_signature_and_chain(&fixture_tsr(), None, FIXTURE_GEN_TIME_UNIX_SECS)
        .unwrap_err();
    assert!(matches!(
        err,
        AnchorError::Parse(message)
            if message.contains("OLYMPUS_ANCHOR_RFC3161_TRUST_ROOTS is required")
    ));
}

#[test]
fn windows_backend_accepts_a_der_encoded_pinned_root() {
    let roots = vec![fixture_root_certificate().to_der().unwrap()];
    verify_cms_signature_and_chain(&fixture_tsr(), Some(&roots), FIXTURE_GEN_TIME_UNIX_SECS)
        .unwrap();
}

#[test]
fn windows_backend_rejects_a_tampered_cms_signature() {
    let fixture = fixture_tsr();
    let mut response = TimeStampResp::from_der(&fixture).unwrap();
    let token = response.time_stamp_token.as_mut().unwrap();
    let mut signed_data = SignedData::from_der(&token.content.to_der().unwrap()).unwrap();
    let signer = signed_data.signer_infos.0.iter().next().unwrap().clone();
    let mut signature = signer.signature.as_bytes().to_vec();
    signature[0] ^= 0x80;
    let mut replacement = signer;
    replacement.signature = OctetString::new(signature).unwrap();
    signed_data.signer_infos = cms::signed_data::SignerInfos::try_from(vec![replacement]).unwrap();
    token.content = Any::from_der(&signed_data.to_der().unwrap()).unwrap();
    let tampered = response.to_der().unwrap();

    let roots = fixture_root_files();
    let err = verify_cms_signature_and_chain(&tampered, Some(&roots), FIXTURE_GEN_TIME_UNIX_SECS)
        .unwrap_err();
    assert!(matches!(err, AnchorError::Parse(_)));
}

#[test]
fn signed_message_digest_must_bind_the_tstinfo() {
    let fixture = fixture_tsr();
    let response = TimeStampResp::from_der(&fixture).unwrap();
    let token = response.time_stamp_token.unwrap();
    let signed_data = SignedData::from_der(&token.content.to_der().unwrap()).unwrap();
    let signer = signed_data.signer_infos.0.iter().next().unwrap();
    let attrs = signer.signed_attrs.as_ref().unwrap();
    let digest_kind = digest_kind(&signer.digest_alg, false).unwrap();

    let err =
        verify_signed_attributes(attrs, &signed_data, b"not the TSTInfo", digest_kind).unwrap_err();
    assert!(matches!(
        err,
        AnchorError::Parse(message) if message.contains("does not bind the TSTInfo")
    ));
}

#[test]
fn signed_attributes_wire_order_must_be_canonical() {
    let fixture = fixture_tsr();
    let mut response = TimeStampResp::from_der(&fixture).unwrap();
    let token = response.time_stamp_token.as_mut().unwrap();
    let signed_data_der = token.content.to_der().unwrap();
    let wire_attrs = signed_attributes_wire_der(&signed_data_der).unwrap();
    let attrs_offset = wire_attrs.as_ptr() as usize - signed_data_der.as_ptr() as usize;

    let mut attrs_value = {
        let mut wire = wire_attrs;
        take_der_tlv(&mut wire, "test signedAttrs").unwrap().value
    };
    let first = take_der_tlv(&mut attrs_value, "first signed attribute").unwrap();
    let second = take_der_tlv(&mut attrs_value, "second signed attribute").unwrap();
    let mut reordered = Vec::with_capacity(wire_attrs.len());
    let header_length = wire_attrs.len() - first.full.len() - second.full.len() - attrs_value.len();
    reordered.extend_from_slice(&wire_attrs[..header_length]);
    reordered.extend_from_slice(second.full);
    reordered.extend_from_slice(first.full);
    reordered.extend_from_slice(attrs_value);
    assert_eq!(reordered.len(), wire_attrs.len());
    let wire_attrs_length = wire_attrs.len();

    let mut non_canonical_signed_data = signed_data_der;
    non_canonical_signed_data[attrs_offset..attrs_offset + wire_attrs_length]
        .copy_from_slice(&reordered);
    token.content = Any::from_der(&non_canonical_signed_data).unwrap();
    let non_canonical_response = response.to_der().unwrap();
    let roots = fixture_root_files();
    let err = verify_cms_signature_and_chain(
        &non_canonical_response,
        Some(&roots),
        FIXTURE_GEN_TIME_UNIX_SECS,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AnchorError::Parse(message) if message.contains("canonical DER wire order")
    ));
}

#[test]
fn signing_certificate_attribute_must_bind_the_signer_certificate() {
    let fixture = fixture_tsr();
    let response = TimeStampResp::from_der(&fixture).unwrap();
    let token = response.time_stamp_token.unwrap();
    let signed_data = SignedData::from_der(&token.content.to_der().unwrap()).unwrap();
    let signer = signed_data.signer_infos.0.iter().next().unwrap();
    let attrs = signer.signed_attrs.as_ref().unwrap();
    let signer_cert = signed_data
        .certificates
        .as_ref()
        .unwrap()
        .0
        .iter()
        .find_map(|choice| match choice {
            CertificateChoices::Certificate(cert)
                if cert.tbs_certificate.subject != cert.tbs_certificate.issuer =>
            {
                Some(cert)
            }
            _ => None,
        })
        .unwrap();

    let err =
        verify_signing_certificate_attribute(attrs, signer_cert, b"not the signer certificate")
            .unwrap_err();
    assert!(matches!(
        err,
        AnchorError::Parse(message)
            if message.contains("does not identify the TSA signer certificate")
    ));
}

#[test]
fn chain_is_checked_at_the_tstinfo_generation_time() {
    let roots = fixture_root_files();
    let err = verify_cms_signature_and_chain(&fixture_tsr(), Some(&roots), 0).unwrap_err();
    assert!(matches!(
        err,
        AnchorError::Parse(message)
            if message.contains("TSTInfo.genTime")
    ));
}

#[test]
fn timestamp_profile_requires_a_critical_exclusive_eku() {
    let fixture = fixture_tsr();
    let response = TimeStampResp::from_der(&fixture).unwrap();
    let token = response.time_stamp_token.unwrap();
    let signed_data = SignedData::from_der(&token.content.to_der().unwrap()).unwrap();
    let mut signer_cert = signed_data
        .certificates
        .unwrap()
        .0
        .iter()
        .find_map(|choice| match choice {
            CertificateChoices::Certificate(cert)
                if cert.tbs_certificate.subject != cert.tbs_certificate.issuer =>
            {
                Some(cert.clone())
            }
            _ => None,
        })
        .unwrap();

    verify_timestamping_certificate_profile(&signer_cert).unwrap();
    let extensions = signer_cert.tbs_certificate.extensions.as_mut().unwrap();
    let eku = extensions
        .iter_mut()
        .find(|extension| extension.extn_id == ID_CE_EXT_KEY_USAGE)
        .unwrap();
    eku.critical = false;
    assert!(verify_timestamping_certificate_profile(&signer_cert).is_err());
}

#[test]
fn configured_trust_root_must_be_a_ca() {
    let root = CertificateDer::from(fixture_signer_certificate().to_der().unwrap());
    let err = build_trust_anchors(&[root], FIXTURE_GEN_TIME_UNIX_SECS).unwrap_err();
    assert!(matches!(
        err,
        AnchorError::Parse(message)
            if message.contains("configured TSA trust root")
                && message.contains("basicConstraints")
    ));
}

#[test]
fn intermediate_profile_allows_an_absent_eku() {
    let mut intermediate = fixture_root_certificate();
    intermediate
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .retain(|extension| extension.extn_id != ID_CE_EXT_KEY_USAGE);
    verify_ca_certificate_profile(&intermediate, "test intermediate").unwrap();
}

#[test]
fn intermediate_profile_rejects_missing_basic_constraints() {
    let mut intermediate = fixture_root_certificate();
    intermediate
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .retain(|extension| extension.extn_id != ID_CE_BASIC_CONSTRAINTS);
    let err = verify_ca_certificate_profile(&intermediate, "test intermediate").unwrap_err();
    assert!(matches!(
        err,
        AnchorError::Parse(message) if message.contains("has no basicConstraints")
    ));
}

#[test]
fn intermediate_profile_rejects_key_usage_without_key_cert_sign() {
    let mut intermediate = fixture_root_certificate();
    let key_usage = intermediate
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|extension| extension.extn_id == ID_CE_KEY_USAGE)
        .expect("fixture CA has a keyUsage extension");
    let digital_signature_only =
        CertificateKeyUsage(x509_cert::ext::pkix::KeyUsages::DigitalSignature.into())
            .to_der()
            .unwrap();
    key_usage.extn_value = OctetString::new(digital_signature_only).unwrap();

    let err = verify_ca_certificate_profile(&intermediate, "test intermediate").unwrap_err();
    assert!(matches!(
        err,
        AnchorError::Parse(message)
            if message.contains("does not permit certificate signing")
    ));
}

#[test]
fn ess_issuer_serial_must_match_the_signer() {
    let signer = fixture_signer_certificate();
    let matching = IssuerSerial {
        issuer: vec![GeneralName::DirectoryName(
            signer.tbs_certificate.issuer.clone(),
        )],
        serial_number: signer.tbs_certificate.serial_number.clone(),
    };
    let parsed = IssuerSerial::from_der(&matching.to_der().unwrap()).unwrap();
    verify_ess_issuer_serial(Some(&parsed), &signer, "SigningCertificateV2").unwrap();

    let mut wrong_serial = parsed.clone();
    wrong_serial.serial_number = SerialNumber::from(u64::MAX);
    let err =
        verify_ess_issuer_serial(Some(&wrong_serial), &signer, "SigningCertificateV2").unwrap_err();
    assert!(matches!(
        err,
        AnchorError::Parse(message) if message.contains("serial number")
    ));

    let wrong_issuer = IssuerSerial {
        issuer: vec![GeneralName::RegisteredId(ID_SHA256)],
        serial_number: signer.tbs_certificate.serial_number.clone(),
    };
    let err =
        verify_ess_issuer_serial(Some(&wrong_issuer), &signer, "SigningCertificateV2").unwrap_err();
    assert!(matches!(
        err,
        AnchorError::Parse(message) if message.contains("signer issuer")
    ));
}
