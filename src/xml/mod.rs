//! The crate's one XML layer.
//!
//! - [`parse`] is the only way the library turns text into a DOM: every
//!   inbound document — and every crate-internal re-parse — goes through it
//!   with the byte, depth, node and attribute limits of its document class
//!   ([`XmlLimits`]). `DOCTYPE` is refused everywhere.
//! - `writer::XmlOut` is the only way the library writes markup: caller values
//!   are escaped with the C14N rules, characters XML 1.0 cannot carry are
//!   refused (never stripped), end tags come from the writer's own stack, and a
//!   position for a later fragment (the `wsse:Security` header) is a reserved
//!   slot rather than a textual placeholder.
//! - [`ns`] holds the namespace URIs, once.

pub(crate) mod limits;
pub(crate) mod ns;
pub(crate) mod parse;
pub(crate) mod writer;

/// The two reads a DOM node is trusted for. `roxmltree` answers
/// `attribute("Id")` with `x:Id` of any namespace, and `text()` with the text
/// before the first comment; a signature covers neither reading.
pub(crate) trait NodeExt<'a> {
    /// The value of the unprefixed attribute `name`.
    fn plain(&self, name: &str) -> Option<&'a str>;
    /// The XPath string value (all text inside, across comments and CDATA),
    /// trimmed; `None` when empty.
    fn value(&self) -> Option<String>;
}

impl<'a> NodeExt<'a> for roxmltree::Node<'a, '_> {
    fn plain(&self, name: &str) -> Option<&'a str> {
        self.attributes()
            .find(|a| a.namespace().is_none() && a.name() == name)
            .map(|a| a.value())
    }

    fn value(&self) -> Option<String> {
        let text: String = self
            .descendants()
            .filter(|n| n.is_text())
            .filter_map(|n| n.text())
            .collect();
        let text = text.trim();
        (!text.is_empty()).then(|| text.to_string())
    }
}

pub(crate) use limits::{MAX_C14N_DEPTH, XmlLimits};
pub(crate) use parse::{parse, parse_bytes};
pub(crate) use writer::{Slot, XmlDoc, XmlFragment, XmlOut};

#[cfg(test)]
mod tests {
    use super::NodeExt as _;

    #[test]
    fn a_node_is_read_as_it_is_signed() {
        let doc = roxmltree::Document::parse(
            r#"<a xmlns:x="urn:x" x:Id="other"><b Id="own" x:Id="other"> 1<!-- -->2<![CDATA[3]]> </b></a>"#,
        )
        .expect("xml");
        let a = doc.root_element();
        assert_eq!(a.plain("Id"), None);
        let b = a.first_element_child().expect("b");
        assert_eq!(b.plain("Id"), Some("own"));
        assert_eq!(b.value().as_deref(), Some("123"));
    }
}
