//! The Peppol Business Message Envelope 2.0 (SBDH): the one place that names
//! sender, receiver, document type and process of a Peppol message.

use super::sbdh::{self, Header, Party};
use super::{DOCUMENT_TYPE_SCHEME, PEPPOL_PARTICIPANT_SCHEME, PROCESS_SCHEME};
use crate::as4::Message;
use crate::error::{Error, Result};
use crate::party::Partner;
use crate::verified::Payload;
use bytes::Bytes;

/// A Business Message Envelope 2.0: the only payload of a Peppol message.
///
/// The envelope already names the sender, the receiver, the document type and
/// the process, so the receiver's lookup and the AS4 header are read from it
/// and cannot disagree with it. asx does not build the envelope or read the
/// document inside.
///
/// Identifiers are `scheme::value` (Peppol Policy for use of identifiers
/// 4.4.0).
///
/// ```no_run
/// use asx::{as4::As4, peppol::{Envelope, Smp}};
///
/// async fn send(smp: &Smp, as4: &As4, sbd: Vec<u8>) -> asx::Result<()> {
///     let envelope = Envelope::parse(sbd)?;
///     let Some(partner) = smp
///         .lookup(envelope.receiver(), envelope.document_type(), envelope.process())
///         .await?
///     else {
///         return Ok(()); // the receiver does not accept this document
///     };
///     as4.send(envelope.message_to(&partner)).await?;
///     Ok(())
/// }
/// ```
#[derive(Debug, Clone)]
pub struct Envelope {
    sender: String,
    receiver: String,
    document_type: String,
    process: String,
    bytes: Bytes,
}

impl Envelope {
    /// Read the identifiers of a complete envelope; the bytes are sent as
    /// given. Fails with [`ErrorKind::Config`](crate::ErrorKind) when it is no
    /// envelope or one of the four identifiers is missing, repeated or empty.
    pub fn parse(envelope: impl Into<Bytes>) -> Result<Envelope> {
        let bytes = envelope.into();
        let header = sbdh::read(&bytes).map_err(|e| refused(&e.message))?;
        Ok(Envelope {
            sender: party("Sender", &header.sender)?,
            receiver: party("Receiver", &header.receiver)?,
            document_type: scope(&header, "DOCUMENTID", DOCUMENT_TYPE_SCHEME)?,
            process: scope(&header, "PROCESSID", PROCESS_SCHEME)?,
            bytes,
        })
    }

    /// The sending participant (C1).
    pub fn sender(&self) -> &str {
        &self.sender
    }

    /// The receiving participant (C4). An access point that does not serve it
    /// answers with [`not_serviced`](super::not_serviced).
    pub fn receiver(&self) -> &str {
        &self.receiver
    }

    /// The document type (scope `DOCUMENTID`).
    pub fn document_type(&self) -> &str {
        &self.document_type
    }

    /// The process (scope `PROCESSID`).
    pub fn process(&self) -> &str {
        &self.process
    }

    /// The AS4 message carrying this envelope to the receiver's access point,
    /// under [`Profile::peppol`](crate::Profile::peppol) (Peppol AS4 2.0.3
    /// §4.6, §4.9): `eb:Service` and its type from the process, `eb:Action`
    /// from the document type, and the `originalSender` and `finalRecipient`
    /// properties from the participants.
    pub fn message_to(&self, access_point: &Partner) -> Message {
        let (scheme, process) = self.process.split_once("::").expect("checked by parse");
        Message {
            envelope: Some(self.clone()),
            ..Message::to(access_point)
                .service(process)
                .service_type(scheme)
                .action(&self.document_type)
                .four_corner(&self.sender, &self.receiver)
                .payload(Payload::new(self.bytes.clone(), "application/xml"))
        }
    }
}

fn refused(detail: &str) -> Error {
    Error::config(format!(
        "the payload is no Peppol Business Message Envelope 2.0: {detail}"
    ))
}

fn party(name: &str, (authority, value): &Party) -> Result<String> {
    if authority != PEPPOL_PARTICIPANT_SCHEME {
        return Err(refused(&format!(
            "{name}/Identifier/@Authority is {authority:?}, not {PEPPOL_PARTICIPANT_SCHEME:?}"
        )));
    }
    Ok(format!("{authority}::{value}"))
}

/// The `scheme::value` of a scope; without its `Identifier` element the
/// default scheme applies.
fn scope(header: &Header, kind: &str, default_scheme: &str) -> Result<String> {
    let scope = header
        .scope(kind)
        .filter(|s| !s.value.is_empty())
        .ok_or_else(|| refused(&format!("not exactly one {kind} scope with a value")))?;
    let scheme = scope.scheme.as_deref().unwrap_or(default_scheme);
    if scheme.contains("::") {
        return Err(refused(&format!("{scheme:?} is no identifier scheme")));
    }
    Ok(format!("{scheme}::{}", scope.value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(authority: &str, scopes: &str) -> String {
        format!(
            r#"<StandardBusinessDocument xmlns="http://www.unece.org/cefact/namespaces/StandardBusinessDocumentHeader"><StandardBusinessDocumentHeader><HeaderVersion>1.0</HeaderVersion><Sender><Identifier Authority="{authority}">0088:1</Identifier></Sender><Receiver><Identifier Authority="iso6523-actorid-upis">0088:2</Identifier></Receiver><DocumentIdentification><Standard>s</Standard><TypeVersion>2.1</TypeVersion><InstanceIdentifier>i</InstanceIdentifier><Type>Invoice</Type><CreationDateAndTime>2026-12-29T12:00:00Z</CreationDateAndTime></DocumentIdentification><BusinessScope>{scopes}</BusinessScope></StandardBusinessDocumentHeader><Invoice/></StandardBusinessDocument>"#
        )
    }

    const DOCUMENT: &str = "<Scope><Type>DOCUMENTID</Type><InstanceIdentifier>urn:x::Invoice##y</InstanceIdentifier></Scope>";
    const PROCESS: &str = "<Scope><Type>PROCESSID</Type><InstanceIdentifier>urn:p</InstanceIdentifier><Identifier>other-scheme</Identifier></Scope>";

    #[test]
    fn identifiers_carry_their_schemes_and_defaults() {
        let e = Envelope::parse(envelope(
            "iso6523-actorid-upis",
            &format!("{DOCUMENT}{PROCESS}"),
        ))
        .expect("envelope");
        assert_eq!(e.sender(), "iso6523-actorid-upis::0088:1");
        assert_eq!(e.receiver(), "iso6523-actorid-upis::0088:2");
        assert_eq!(e.document_type(), "busdox-docid-qns::urn:x::Invoice##y");
        assert_eq!(e.process(), "other-scheme::urn:p");
    }

    #[test]
    fn a_missing_repeated_or_foreign_identifier_is_refused() {
        let upis = "iso6523-actorid-upis";
        for (authority, scopes, names) in [
            (upis, PROCESS.to_string(), "DOCUMENTID"),
            (upis, DOCUMENT.to_string(), "PROCESSID"),
            (upis, format!("{DOCUMENT}{DOCUMENT}{PROCESS}"), "DOCUMENTID"),
            ("GLN", format!("{DOCUMENT}{PROCESS}"), "Sender"),
        ] {
            let err = Envelope::parse(envelope(authority, &scopes)).expect_err(names);
            assert_eq!(err.kind(), crate::ErrorKind::Config);
            assert!(err.to_string().contains(names), "{err}");
        }
        Envelope::parse(&b"<Invoice/>"[..]).expect_err("a bare document");
    }

    /// Copied from Peppol Business Message Envelope 2.0.2 §3.1 (non-normative
    /// example): a foreign witness, unlike a round trip through our own
    /// serializer and parser.
    const BME_EXAMPLE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<StandardBusinessDocument xmlns="http://www.unece.org/cefact/namespaces/StandardBusinessDocumentHeader">
  <StandardBusinessDocumentHeader>
    <HeaderVersion>1.0</HeaderVersion>
    <Sender>
      <Identifier Authority="iso6523-actorid-upis">0088:7315458756324</Identifier>
    </Sender>
    <Receiver>
      <Identifier Authority="iso6523-actorid-upis">0088:4562458856624</Identifier>
    </Receiver>
    <DocumentIdentification>
      <Standard>urn:oasis:names:specification:ubl:schema:xsd:Invoice2</Standard>
      <TypeVersion>2.1</TypeVersion>
      <InstanceIdentifier>123123</InstanceIdentifier>
      <Type>Invoice</Type>
      <CreationDateAndTime>2019-02-01T15:42:10Z</CreationDateAndTime>
    </DocumentIdentification>
    <BusinessScope>
      <Scope>
        <Type>DOCUMENTID</Type>
        <InstanceIdentifier>urn:oasis:names:specification:ubl:schema:xsd:Invoice-2::Invoice##urn:cen.eu:en16931:2017#compliant#urn:fdc:peppol.eu:2017:poacc:billing:3.0::2.1</InstanceIdentifier>
        <Identifier>busdox-docid-qns</Identifier>
      </Scope>
      <Scope>
        <Type>PROCESSID</Type>
        <InstanceIdentifier>urn:fdc:peppol.eu:2017:poacc:billing:01:1.0</InstanceIdentifier>
        <Identifier>cenbii-procid-ubl</Identifier>
      </Scope>
      <Scope>
        <Type>COUNTRY_C1</Type>
        <InstanceIdentifier>BE</InstanceIdentifier>
      </Scope>
    </BusinessScope>
  </StandardBusinessDocumentHeader>
  <Invoice/>
</StandardBusinessDocument>"#;

    #[test]
    fn the_specifications_example_gives_its_identifiers() {
        let e = Envelope::parse(BME_EXAMPLE).expect("the specification's example");
        assert_eq!(e.sender(), "iso6523-actorid-upis::0088:7315458756324");
        assert_eq!(e.receiver(), "iso6523-actorid-upis::0088:4562458856624");
        assert_eq!(
            e.document_type(),
            "busdox-docid-qns::urn:oasis:names:specification:ubl:schema:xsd:Invoice-2::Invoice##urn:cen.eu:en16931:2017#compliant#urn:fdc:peppol.eu:2017:poacc:billing:3.0::2.1"
        );
        assert_eq!(
            e.process(),
            "cenbii-procid-ubl::urn:fdc:peppol.eu:2017:poacc:billing:01:1.0"
        );
        // Any prefix, and a comment inside a value.
        let prefixed = BME_EXAMPLE
            .replace("xmlns=", "xmlns:sh=")
            .replace("</", "</sh:")
            .replace('<', "<sh:")
            .replace("<sh:/sh:", "</sh:")
            .replace("<sh:?", "<?")
            .replace("0088:7315458756324", "0088:<!-- -->7315458756324");
        assert_eq!(Envelope::parse(prefixed).expect("sh:").sender(), e.sender());
    }
}
