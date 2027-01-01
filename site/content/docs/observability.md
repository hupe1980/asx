+++
title = "Observability"
description = "Tracing spans, metrics and the audit record of every AS2 and AS4 exchange, with typed non-repudiation evidence."

[extra]
seo_title = "AS2 and AS4 tracing, metrics and audit records"
+++

Three observability seams; none can change what happens to a message:

- **`tracing`**: every send, receive, signature, decryption, receipt, MDN, SMP lookup, revocation check and audit write runs in a documented span.
- **`metrics`** (feature `metrics`): seven counters and histograms through the [`metrics`](https://docs.rs/metrics) facade.
- **[`AuditSink`](#audit-records)**: one evidence record per exchange leg.

The library never installs a subscriber or recorder and reads no environment variable. With nothing installed, spans cost a disabled-callsite check and metric macros are no-ops. Only an audit sink declared `Durable` can fail an exchange.

The tables below are a public contract, checked both ways against what the test suite emits (`tests/telemetry_contract.rs`, `tests/metrics_contract.rs`).

## Wiring it up

The application installs a subscriber and a recorder, for example:

```toml
[dependencies]
asx = { version = "0.26", features = ["metrics"] }
tracing-subscriber = { version = "0.3", features = ["env-filter", "json"] }
metrics-exporter-prometheus = "0.17"
```

```text
// in the application's main, once:
tracing_subscriber::fmt().json().with_env_filter("info,asx=info").init(); // asx=debug for the child spans
metrics_exporter_prometheus::PrometheusBuilder::new().install()?;
```

For OpenTelemetry, add `tracing-opentelemetry` as a layer: `asx.*` spans become OpenTelemetry spans under the caller's span (for example `tower-http`'s `TraceLayer`). The library propagates no `traceparent` header.

## Tracing

### Target

Every span and event uses the target `asx`: filter with `RUST_LOG=asx=info` (`asx=debug` for the child spans).

### Spans

Values learned during the operation (`outcome`, `error.kind`, `ebms.code`, `duplicate`, `duration_ms`, …) are recorded before the span closes; a field that does not apply stays empty.

| Span | Level | Fields |
|---|---|---|
| `asx.send` | INFO | `protocol`, `profile`, `partner`, `message_id`, `outcome`, `error.kind`, `ebms.code`, `duration_ms` |
| `asx.receive` | INFO | `protocol`, `profile`, `partner`, `message_id`, `outcome`, `error.kind`, `ebms.code`, `duplicate`, `duration_ms` |
| `asx.sign` | DEBUG | `algorithm`, `reference_count` |
| `asx.verify` | DEBUG | `algorithm`, `signer.fingerprint`, `outcome` |
| `asx.encrypt` | DEBUG | `algorithm`, `key_transport` |
| `asx.decrypt` | DEBUG | `algorithm`, `outcome` |
| `asx.receipt` | DEBUG | `message_id`, `signed`, `nrr`, `outcome` |
| `asx.mdn` | DEBUG | `message_id`, `disposition`, `signed`, `outcome` |
| `asx.smp_lookup` | DEBUG | `participant_scheme`, `document_type`, `transport_profile`, `outcome` |
| `asx.revocation` | DEBUG | `method`, `source`, `signer.fingerprint`, `outcome`, `reason` |
| `asx.audit` | DEBUG | `record_id`, `durability`, `outcome` |

- **`asx.send`** covers one `As4::send`, `As2::send`, `As2::send_async_mdn` or `As2::verify_async_mdn` call, including the verification of the receipt or MDN.
- **`asx.receive`** covers one request handled by an `Inbound`, from the first byte read to the response, the handler call included.
- Child spans nest under whichever of the two is current, also on the crypto pool.
- **`asx.mdn`** covers the verification of one MDN, synchronous or asynchronous, inside `asx.send`; `disposition` is the disposition type and modifier class (`processed`, `processed/warning`, `processed/error`, `failed`), never the partner's text; `signed` whether it was signed.
- **`asx.revocation`** covers the check of one non-anchor certificate of a verified signer's path, top-down, after the signature and the sender rule. `method` is the source that decided (`crl` when the certificate names no source), `source` whether the data came from the cache or the network.

Field values: identifiers verbatim; `signer.fingerprint` is the lowercase hex SHA-256 of the DER certificate, the only certificate datum recorded; `participant_scheme` and `document_type` carry identifier **schemes**, never a participant value; `duration_ms` is an integer.

Never recorded: payload or wire bytes, filenames from a message, private keys, secrets, HTTP header values other than `Content-Type`, certificate subject or issuer names.

### Values

| Field | Span | Values |
|---|---|---|
| `protocol` | `asx.send`, `asx.receive` | `as2`, `as4` |
| `outcome` | `asx.send` | `delivered`, `sent`, `partner_error`, `indeterminate`, `config`, `transport`, `storage` |
| `outcome` | `asx.receive` | `accepted`, `duplicate`, `in_flight`, `rejected`, `storage` |
| `outcome` | `asx.verify`, `asx.decrypt`, `asx.receipt`, `asx.mdn`, `asx.smp_lookup`, `asx.audit` | `ok`, `failed` |
| `outcome` | `asx.revocation` | `good`, `revoked`, `unknown`, `error` |
| `error.kind` | `asx.send`, `asx.receive` | `config`, `rejected`, `partner_error`, `transport`, `indeterminate`, `storage` |
| `nrr` | `asx.receipt` | `verified`, `absent`, `mismatch`, `n/a` |
| `method` | `asx.revocation` | `ocsp`, `crl` |
| `source` | `asx.revocation` | `cache`, `network` |
| `reason` | `asx.revocation` | `ca_distrusted`, `not_obtainable`, `no_source`, `refresh_failing` |
| `durability` | `asx.audit` | `durable`, `best_effort` |

`ebms.code` is an ebMS 3.0 §6.7 error code (`EBMS:0001` … `EBMS:0303`). `error.kind` names an `ErrorKind` (`storage` is `ErrorKind::Backend`) and is also an audit record's `error_kind`.

### Closing events

Every `asx.send` and `asx.receive` span ends with exactly one event inside it.

| Span | Condition | Level | Message |
|---|---|---|---|
| `asx.send` | delivered, or sent awaiting an asynchronous MDN | INFO | `message sent` |
| `asx.send` | the partner answered with an `eb:Error` or a negative MDN | WARN | `partner returned an error` |
| `asx.send` | transmitted, no verifiable receipt | ERROR | `delivery indeterminate` |
| `asx.send` | failed before or during transmission (`config`, `transport`, `storage`) | WARN | `send failed` |
| `asx.receive` | accepted | INFO | `message received` |
| `asx.receive` | duplicate or in flight | INFO | `duplicate message` |
| `asx.receive` | rejected, before or after authentication | WARN | `message rejected` |

`message rejected` has the fields `error.kind`, `ebms.code` (AS4) and `error`: the reason, as text for a person. The sender is told less, and no caller is returned this error, so this event is where to look first. When your handler refused the message it is your error with its sources; it may quote identifiers from the message.

Other events:

- an audit sink's failure: ERROR `audit record not written` (fields `record_id`, `message_id`, `signal.sha256`, `durability`) inside `asx.audit`;
- revocation status `revoked` or `unknown`: WARN `certificate revocation status` (field `outcome`) inside `asx.revocation`;
- a CA distrusted under the BDEW three-day rule: WARN `issuing CA distrusted`, and a CRL whose refresh keeps failing: WARN `CRL refresh failing`, both with fields `ca.fingerprint` (SHA-256 of the CA certificate), `since` (the last successful fetch, the passed `nextUpdate` or the first failed refresh, RFC 3339) and `reason`;
- everything else is DEBUG.

## Metrics

Feature `metrics`. Descriptions and units are registered on first emission. Label values come from the closed sets above; no label carries a partner, participant, message or certificate identifier.

| Name | Type | Labels |
|---|---|---|
| `asx_messages_sent_total` | counter | `protocol`, `outcome` |
| `asx_messages_received_total` | counter | `protocol`, `outcome` |
| `asx_receipt_verifications_total` | counter | `protocol`, `outcome`, `nrr` |
| `asx_revocation_checks_total` | counter | `method`, `outcome` |
| `asx_audit_failures_total` | counter | `durability` |
| `asx_send_duration_seconds` | histogram | `protocol`, `outcome` |
| `asx_receive_duration_seconds` | histogram | `protocol`, `outcome` |

- `asx_messages_*` and the duration histograms: when `asx.send` / `asx.receive` close, with the span's `outcome`.
- `asx_receipt_verifications_total`: when the verification of an AS4 receipt or an AS2 MDN ends (`outcome` `ok`/`failed`).
- `asx_revocation_checks_total`: when `asx.revocation` closes.
- `asx_audit_failures_total`: when a sink returns `Err`.

There is no `profile` label; the preset name is the span field `profile`.

## Audit records

Install an [`AuditSink`](https://docs.rs/asx/latest/asx/trait.AuditSink.html) per client with `Builder::audit`; without one nothing is stored, but the record is still returned by `Verified::evidence()` and `Error::evidence()`. Implementing a sink, and what a sink failure means, is on the [persistence page](@/docs/persistence.md#the-audit-sink).

### When a record is written

| Leg | Direction / outcome | `signal` |
|---|---|---|
| AS4 send, receipt verified | outbound / `delivered` | the receipt as received |
| AS4 send, `eb:Error` received | outbound / `partner_error` | the error signal |
| AS4 send, response unverifiable | outbound / `indeterminate` | the response bytes, if any |
| AS2 send (or `verify_async_mdn`) answered by an MDN | outbound / `delivered`, `partner_error` or `indeterminate` | the MDN |
| AS4 or AS2 receive, handler returned `Ok` | inbound / `accepted` | the receipt or MDN issued for it |
| AS4 test message (ebMS3 ping or Fahrplan test) | inbound / `accepted` (`is_test()`) | the receipt issued for it |
| AS4 or AS2 duplicate (authenticated) | inbound / `duplicate` | the fresh receipt or MDN issued for it |
| In flight, or refused (before or after authentication) | — | no record |

Every positive receipt or MDN asx signs has a record, and a record is written **before** that receipt leaves: before an inbound dedup claim is accepted, and before a verified receipt or MDN is returned to you. A failing durable sink withholds the receipt (HTTP 500, `EBMS:0004`; AS2: HTTP 500), so a receipt never exists without its record.

One inbound leg has one `record_id`: the handler's `Verified::evidence()` (at handoff, without a signal) and the stored record share it. A leg that fails before its record is written never reuses its id.

### The stored form

`AuditRecord` is opaque; a sink stores its serde form. Bytes are standard base64 with padding, digests lowercase hex, `recorded_at` and `handed_off_at` RFC 3339 UTC with three fractional digits, absent values `null`, enums snake_case; unknown fields are ignored on read, so newer records still load.

| Accessor | Returns |
|---|---|
| `record_id()` | UUIDv7, the idempotency key; one per leg |
| `message_id()` | the user message's `eb:MessageId` / AS2 `Message-ID` |
| `partner()` | the counterparty: the configured partner on a send, the sender's `eb:From` PartyId / `AS2-From` on a receive |
| `local_party()` | the local party's configured id (sender on a send, receiver on a receive) |
| `protocol()`, `direction()` | `Protocol::{As2, As4}`, `Direction::{Outbound, Inbound}` |
| `is_test()` | the user message was a test (ebMS3 test action with the ebMS3 test service or the BDEW Fahrplan service): receipted, never delivered |
| `signer()` | the counterparty certificate the library verified: the receipt or MDN signer on a send, the message signer on a receive; `None` when nothing verified or the stored DER does not parse |
| `references()` | the `ds:Reference`s (`uri()`, `digest_algorithm()`, `digest()`) the user message's signature covered; empty for AS2 |
| `outcome()` | `AuditOutcome`: `Delivered`, `PartnerError`, `Indeterminate` (send); `Accepted`, `Duplicate` (receive) |
| `receipt()` | the positive receipt (`message_id()`, `timestamp()`, `ref_to_message_id()`, `references()`, `is_nrr()`) on `Delivered`, `Accepted` and `Duplicate`; `None` otherwise |
| `handed_off_at()` | when the handler got the message (`Accepted` legs whose handler ran) |
| `signal()` | the receipt, MDN or `eb:Error` bytes as on the wire |

asx never builds a record whose receipt names another message. In the stored form, `signal.ref_to_message_id` is that acknowledgement, read by `receipt().ref_to_message_id()`; the top-level `ref_to_message_id` is the *user message's own* `eb:RefToMessageId` (usually `null`), not the signal's.

`receipt().is_nrr()` is Non-Repudiation of Receipt: the signal is signed and names `message_id()`; AS4, `signal.nrr` (`receipt().references()`) echoes every `references()` entry with the same algorithm and digest, in any order, no URI twice; AS2, the MIC matched. The rule is re-applied on every read, so a record changed in storage reads `false`; it still deserializes, for investigation. Every receipt asx issues is NRR (its `signal.nrr` is what it echoed); a partner's is not only under the `ReceiptWithoutNonRepudiation` or `UnsignedMdn` quirk.

`signal.message_id` and `signal.timestamp` are the signal's own values as written: for a receipt asx issues, the `eb:MessageId` and the millisecond `eb:Timestamp` it signed (AS2: the `Message-ID` header and the CMS `signingTime`). A received AS2 MDN records neither: its `Message-ID` is not signed.

```json
{
  "record_id": "01929d3e-6a1b-7c3e-9f00-3b5c2e4d1a77",
  "recorded_at": "2026-10-16T09:30:12.345Z", "handed_off_at": null,
  "protocol": "as4", "direction": "outbound", "outcome": "delivered",
  "message_id": "c2a1f6e0-…@sender.example", "ref_to_message_id": null,
  "conversation_id": "conv-1", "local_party": "9900000000001", "partner": "9900000000002",
  "profile": "bdew-1.2", "service": "…", "action": "…",
  "message_timestamp": "2026-10-16T09:30:11.902Z",
  "signer": { "certificate_der": "MIIB…", "fingerprint_sha256": "3f1c…" },
  "references": [ { "uri": "#body", "digest_algorithm": "http://www.w3.org/2001/04/xmlenc#sha256", "digest": "q1w2…" } ],
  "mic": null,
  "signal": {
    "bytes": "PD94bWwg…", "sha256": "9a8b…", "message_id": "receipt-7@partner.example",
    "ref_to_message_id": "c2a1f6e0-…@sender.example", "timestamp": "2026-10-16T09:30:12.201Z",
    "signed": true, "nrr": [ { "uri": "#body", "digest_algorithm": "…", "digest": "q1w2…" } ]
  },
  "disposition": "receipt", "error_kind": null, "ebms_code": null, "quirks": []
}
```

`tests/fixtures/audit/record-as4-delivered.json` and `record-as2-mdn.json` pin this form. `quirks` lists every [partner quirk](@/docs/profiles.md#partners-and-quirks) the leg relied on.

### Check your sink before production

`asx::testkit::audit::conformance` checks the `durability()` claim through fresh handles to the same store.

```rust,no_run
use asx::{AuditRecord, BoxFuture};
use asx::testkit::audit::{conformance, AuditSinkHarness, MemoryAuditSink};

/// Opens handles to the store under test. `MemoryAuditSink` stands in for
/// yours: its clones share one store, as connections to a database do.
struct Harness(MemoryAuditSink);

impl AuditSinkHarness for Harness {
    type Sink = MemoryAuditSink;
    fn open(&self) -> BoxFuture<'_, MemoryAuditSink> {
        Box::pin(async move { self.0.clone() })
    }
    fn read_all<'a>(&'a self, sink: &'a MemoryAuditSink) -> BoxFuture<'a, Vec<AuditRecord>> {
        Box::pin(async move { sink.records() })
    }
}

#[tokio::main]
async fn main() {
    let failures = conformance(&Harness(MemoryAuditSink::new())).await;
    assert!(failures.is_empty(), "{failures:#?}");
}
```

| Check | Fails a sink that … |
|---|---|
| `audit.declares_durable` | declares `BestEffort` (nothing else runs) |
| `audit.recorded_is_readable` | acknowledges a record that its own handle cannot read |
| `audit.records_survive_a_fresh_handle` | keeps records per handle |
| `audit.every_field_round_trips` | loses or alters a field of `sample_records()` |
| `audit.bytes_round_trip_exactly` | alters non-UTF-8 bytes (a 1 MiB signal included) |
| `audit.record_is_idempotent_by_id` | stores a retried record twice |
| `audit.distinct_ids_are_distinct_records` | merges records that share a `message_id` |
| `audit.concurrent_records_all_land` | loses records under 64 concurrent writes over 8 handles |
