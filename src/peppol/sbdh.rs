//! Reading the header of a Business Message Envelope 2.0. asx never writes
//! one and never looks at the document inside.

use crate::core::{AsxError, ErrorCode, ErrorContext, Result};
use crate::xml::{NodeExt as _, ns};
use roxmltree::Node;

/// `(Authority, value)` of a party identifier.
pub(super) type Party = (String, String);

/// What asx reads of a `StandardBusinessDocumentHeader`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Header {
    pub(super) sender: Party,
    pub(super) receiver: Party,
    /// `DocumentIdentification/InstanceIdentifier`.
    pub(super) instance_identifier: String,
    pub(super) scopes: Vec<Scope>,
}

/// One `BusinessScope/Scope`; the value is empty for an indicator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Scope {
    pub(super) kind: String,
    pub(super) value: String,
    pub(super) scheme: Option<String>,
}

impl Header {
    /// The scope of a kind; a repeated or absent one is none.
    pub(super) fn scope(&self, kind: &str) -> Option<&Scope> {
        let mut found = self.scopes.iter().filter(|s| s.kind == kind);
        let first = found.next()?;
        found.next().is_none().then_some(first)
    }
}

fn malformed(detail: String) -> AsxError {
    AsxError::new(
        ErrorCode::ParseFailed,
        detail,
        ErrorContext::new("sbdh_read"),
    )
}

fn children<'a, 'i>(
    parent: Node<'a, 'i>,
    name: &'static str,
) -> impl Iterator<Item = Node<'a, 'i>> {
    parent
        .children()
        .filter(move |n| n.is_element() && n.has_tag_name((ns::SBDH, name)))
}

fn one<'a, 'i>(parent: Node<'a, 'i>, name: &'static str) -> Result<Node<'a, 'i>> {
    let mut found = children(parent, name);
    match (found.next(), found.next()) {
        (Some(node), None) => Ok(node),
        _ => Err(malformed(format!("not exactly one {name}"))),
    }
}

/// Read the header of `document`: a `StandardBusinessDocument` with its
/// header and one business document.
pub(super) fn read(document: &[u8]) -> Result<Header> {
    let doc = crate::xml::parse_bytes(
        document,
        crate::xml::XmlLimits::payload(crate::core::DEFAULT_MAX_BODY_BYTES),
        "sbdh_read",
    )?;
    let root = doc.root_element();
    if !root.has_tag_name((ns::SBDH, "StandardBusinessDocument")) {
        return Err(malformed(
            "the root element is no StandardBusinessDocument".to_string(),
        ));
    }
    let header = one(root, "StandardBusinessDocumentHeader")?;
    if root.children().filter(Node::is_element).count() != 2 {
        return Err(malformed(
            "the envelope does not carry exactly one document".to_string(),
        ));
    }
    let party = |name: &'static str| -> Result<Party> {
        let identifier = one(one(header, name)?, "Identifier")?;
        Ok((
            identifier
                .plain("Authority")
                .unwrap_or_default()
                .to_string(),
            identifier
                .value()
                .ok_or_else(|| malformed(format!("the {name} is empty")))?,
        ))
    };
    let scopes = children(header, "BusinessScope")
        .flat_map(|b| children(b, "Scope"))
        .map(|scope| {
            Ok(Scope {
                kind: one(scope, "Type")?.value().unwrap_or_default(),
                value: one(scope, "InstanceIdentifier")?
                    .value()
                    .unwrap_or_default(),
                scheme: children(scope, "Identifier").next().and_then(|n| n.value()),
            })
        })
        .collect::<Result<_>>()?;
    Ok(Header {
        sender: party("Sender")?,
        receiver: party("Receiver")?,
        instance_identifier: one(one(header, "DocumentIdentification")?, "InstanceIdentifier")?
            .value()
            .ok_or_else(|| malformed("the InstanceIdentifier is empty".to_string()))?,
        scopes,
    })
}
