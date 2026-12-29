+++
title = "Documentation"
description = "Guides for sending and receiving AS2 and AS4 messages in Rust with asx: setup, network profiles, keys, persistence, observability and security."
sort_by = "title"
template = "section.html"
page_template = "page.html"
aliases = ["/docs/architecture/"]

[extra]
seo_title = "Documentation: AS2 and AS4 in Rust"
+++

The guides assume you know AS2 or AS4 and say what asx fixes and what you
decide.

1. [Getting started](@/docs/getting-started.md): install, send, receive, handle errors.
2. [Profiles](@/docs/profiles.md): what each network preset fixes and what `build()` refuses.
3. [AS4](@/docs/as4.md) and [AS2](@/docs/as2.md): protocol details you act on.
4. [Keys and certificates](@/docs/keys.md): `KeyPair`, HSM/KMS keys, rollover.
5. [Persistence](@/docs/persistence.md): duplicate detection and the audit sink.
6. [Observability](@/docs/observability.md): spans, metrics, audit records.
7. [Security model](@/docs/security.md): what is checked, in which order.
8. [Testing](@/docs/testing.md): test PKI, loopback partner, store suites.
9. [Conformance](@/docs/conformance.md): the independent implementations asx is tested against.

Every Rust sample is compiled in CI. Types are in the
[API documentation](https://docs.rs/asx), releases and upgrade notes in the
[changelog](https://github.com/hupe1980/asx/blob/main/CHANGELOG.md).
