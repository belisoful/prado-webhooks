# Changelog

All notable changes to this package are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- PHP 8.2 or newer is required, as PRADO 4.4 now requires it. The Composer platform and the
  CI matrix follow; a package pinned to 8.1 could no longer install the framework at all.
- `TWebhookSender` waits out a retry backoff through PRADO's `TAsync::sleep()` rather than
  `usleep`. From the main fiber the wait runs the event loop until it is over, as before
  from the caller's point of view; from a worker fiber -- a `send()` started with
  `TAsync::run()`, or from a cron task -- it yields, so a backoff holds that one delivery
  rather than the whole process. `pause()` keeps its signature, so a subclass that
  overrides it to skip the wait still does.
- `ext-openssl` and `ext-mbstring` are required; both were already used unguarded. `ext-pdo`,
  `ext-curl` and `ext-sodium` are suggested.
- PRADO's rewritten HTTP client is required, the PSR-18 `THttpClient` of the current 4.4
  `master`; the package did not work with it before. `TWebhookDelivery::getResponse()`
  returns a PSR-7 `ResponseInterface`, so its body is a stream, a header is read with
  `getHeaderLine()`, and there is no `isSuccess()`: use `TWebhookDelivery::getSuccessful()`.
  `TWebhookSender::parseRetryAfter()` takes one. `psr/http-message` is required for it.
- A substituted `HttpClient` keeps its own timeout and redirect settings: the sender passes
  its own with every request, so a redirect is refused and an interleaved delivery keeps its
  timeout whatever the client says. A `TCachedHttpClient` is no longer a `THttpClient` in
  PRADO and is not accepted; it never cached a delivery.
- A request made in a fiber yields to the others while it waits, since the framework's client
  chooses an asynchronous handler there.
- A URL or header that no request can carry, such as a header value with a line break, fails
  that delivery on its first attempt, and the targets after it are still sent to.
- The SNS certificate URL pattern accepts only Amazon's own
  `SimpleNotificationService-<hex>.pem` file, not any `.pem` path on an SNS host.
- An attempt is counted as it starts, so one whose runner never reported back -- killed, or
  out of memory on a receiver's endless response -- is counted too, and the delivery is
  abandoned once its attempts run out, with `TWebhookModule::STATUS_UNREPORTED` as its last
  status.
- `IWebhookQueue::succeed()` is recorded whether or not the caller still holds the lease;
  `reschedule()` and `abandon()` still need it. A queue of your own that guards `succeed()`
  by the lease should stop.
- `LeaseSeconds` has to outlast one attempt with `TDbWebhookQueue`, no longer the batch.
- The service checks the method before reading the body, and reads a body without a
  declared length only to `MaxBodySize` plus one byte.
- A request with no service parameter reaches `DefaultEndpoint`, as the property describes.
- `TTokenWebhookSignature` matches its `Prefix`, the authentication scheme, case-insensitively.
- `@query-param` values are canonicalized as RFC 9421 section 2.2.8 says: `+` is a space,
  re-encoded `%20`, and `~` is encoded while `*` is not.
- Error messages that did not fit the condition raising them are reworded or given codes of
  their own: `webhooks_verify_only` for SNS signing, `webhooks_payload_form_invalid` for a
  form payload that is not an array, `webhooks_child_not_array` for a single child, and
  `webhooks_algorithm_invalid` for a body hash algorithm or ed25519 this PHP lacks.
- The `@method dy*` tags are removed: no dynamic event was ever raised under those names.

### Added

- `IWebhookAttemptQueue`, a queue whose `begin()` confirms a claimed delivery, counts the
  attempt and renews the lease just before it is sent. `TDbWebhookQueue` implements it; a
  queue that implements only `IWebhookQueue` works as before.
- `TWebhookSender::containingHandlerErrors()`, which contains handler errors for one fiber.
  A drain uses it instead of setting the sender-wide `ContainHandlerErrors`.
- A drain stops between deliveries when a cron `TaskTimeout` cancels its run, and returns
  what it did not attempt at once; `TWebhookModule::CANCELLATION_CONTEXT_KEY` names where
  the token is found.
- `MaxRetryDelay` and `ContainHandlerErrors` on `TWebhookModule`, passed to its sender.
- `TCompositeWebhookSignature::getSigningSignatures()`.

### Fixed

- Every error message that quoted a placeholder, as in `'{0}'`, printed the literal text
  `{0}` instead of the value: PRADO 4.4 now formats a message file entry as an ICU
  MessageFormat pattern, in which an apostrophe next to a brace quotes what follows. The
  apostrophes are doubled, `''{0}''`, which ICU renders as the value in single quotes. The
  package standard checks now render every message with every argument and fail on one that
  goes missing.
- A `TAnyWebhookSignature` or `TAllWebhookSignature` configured as an endpoint's or the
  module's `<signature>`, in XML or PHP, was built without its children and threw on every
  delivery; it is built with them.
- Two drains in one process, or a drain and an inline send, could switch the sender's
  `ContainHandlerErrors` under each other, so a handler error after a 2xx sent an accepted
  delivery again.
- A delivery that killed its runner used up the attempts of the others in its batch, which
  were abandoned without having been sent. Only the delivery being sent is counted (#1).
- A runner that lost its leases while a receiver was slow went on to send the rest of its
  batch alongside the runner that had taken it over. It now skips them (#1).
- A delivery accepted after its lease ran out was left pending, and could be sent again. It is
  recorded (#2).
- A signature over `{url}`, or over an RFC 9421 component of it, covers the URL as it is
  requested. The framework's request lowercases the host, drops a default port and encodes
  characters such as the brackets of `?tag[]=1`, so signed as configured it did not verify.
- A `Retry-After` HTTP-date far in the future, such as `@99999999999999999`, made
  `parseRetryAfter()` throw a `TypeError`; it saturates as the seconds form does.
- A queued payload holding an empty object or an object keyed `"0"`, `"1"`, ... came back
  as an array and was sent as `[]` or a list; it is sent as it was queued.
- `reschedule()` and `abandon()` on an item that carries no lease no longer release the lease
  of a runner that holds the row, as `remove()` already did.
- A chunked `prune()` no longer deletes a row set back to pending between its two statements.
- Two runners creating the queue table at once no longer fail on the second `CREATE INDEX`;
  a missing table is reported with the database's own error.
- A `Host` header the framework cannot parse, such as `example.com:abc`, no longer answers
  every endpoint with a 500.
- Two XML endpoints with the same id are refused; the later one replaced the earlier, verifier
  and all.
- A property written beside `class` in a PHP `signature` array, rather than inside
  `properties`, is refused; it was ignored, which for a JWT `Audience` or `Issuer` dropped the
  check.
- `TPublicKeyWebhookSignature` signs the delivery id when `PayloadFormat` covers `{id}`, and
  sends it; it signed an empty id, so its own deliveries never verified.
- A timestamp must be whole seconds in digits. `is_numeric` accepted `1700000000.5`, which
  under `{timestamp}.{body}` let a replay move bytes between the timestamp and the body.
- HMAC, fielded and public-key signing refuse a `Source` other than `header`, as the token
  scheme does, rather than returning a header the receiver never reads.
- The module refuses `TSnsWebhookVerifier`, or a composite with nothing that can sign, as its
  `<signature>` at boot rather than on the first send.

## [0.1.0] - 2026-09-27

The first release. Before it was tagged the package went through a full security review;
every finding is fixed here, and the review is recorded in the commit history rather than
as changes to a version nobody ran.

### Added

- The package, from the PRADO extension skeleton.
- `TWebhookService` and `TWebhookEndpoint`: the inbound half. One endpoint per provider,
  reachable at `index.php?webhook=<id>`, each with its own verifier and an `onWebhook`
  event. The service raises `onWebhook` for every endpoint's accepted deliveries.
- `TWebhookEventParameter`: the inbound request and the response a handler shapes, with
  array access to the decoded payload and the raw body kept separate from it.
- `TWebhookModule`, `TWebhookSender`, `TWebhookTarget` and `TWebhookDelivery`: the outbound
  half. Deliveries are signed, sent inside the request, and retried with a doubling backoff
  that honors `Retry-After`; `onSending`, `onDelivered` and `onFailed` report each one.
- `TWebhookTarget::ensure()`, which takes a target, a URL, or an application's own
  subscription row as an array -- `secret` being shorthand for an HMAC signature.
- `TWebhookRequest`: everything a signature scheme may look at -- the raw body, the headers,
  the method, the URL, the request parameters, and the peer address -- built by both halves,
  so schemes that sign the URL or the form parameters can be expressed at all.
- A general signature layer, one class per *shape* rather than per provider, each
  implementing both `IWebhookVerifier` and `IWebhookSigner` unless the shape has no outbound
  form: `THmacWebhookSignature`, `TFieldedWebhookSignature`, `TPublicKeyWebhookSignature`,
  `TJwtWebhookSignature` (HS, RS and ES at 256, 384 and 512),
  `THttpMessageWebhookSignature` (RFC 9421), `TTokenWebhookSignature`, `TIpWebhookVerifier`,
  and the `TAnyWebhookSignature` / `TAllWebhookSignature` composites.
- `TSnsWebhookVerifier`, the one provider-specific class: Amazon SNS signs a canonicalization
  of the message body's own fields, which no payload template can produce. `TopicArn` is
  required, because the certificate is Amazon's rather than any one sender's.
- Guaranteed delivery, as an alternative to sending inline: `TWebhookModule::queue()` writes
  a delivery to an `IWebhookQueue`, `TDbWebhookQueue` keeps those in a database table, and
  `TWebhookCronTask` sends them from PRADO's own cron. `TWebhookPruneCronTask` removes
  finished ones. Claiming is a lease rather than a lock, so a runner that dies mid-attempt
  has its work picked up; the guarantee is at-least-once, and the delivery id is stable
  across every attempt so a receiver can deduplicate. Write-backs name the lease, so a runner
  that finishes late cannot disturb the one that took over, and a delivery that cannot be
  built costs itself an attempt rather than ending the run. A status the sender's
  `RetryStatusCodes` does not retry settles a queued delivery as failed at once, as it
  would inline. The queue is exercised against SQLite, MySQL and PostgreSQL; its time
  columns are 64-bit and its payload column on MySQL is `MEDIUMTEXT`.
- `onDequeue`, where an application puts back a target it deliberately did not store --
  queueing a reference rather than a secret keeps keys out of the queue table entirely.
- `BodyHashName`, which binds a delivery to its body for the schemes whose signed payload
  leaves the body out and carries a digest of it in the URL instead.
- RSASSA-PSS: `Padding` and `SaltLength` on `TPublicKeyWebhookSignature`, and
  `rsa-pss-sha512` in `THttpMessageWebhookSignature`, which is the algorithm RFC 9421
  recommends. PHP's `openssl_verify` takes no padding argument, so the key is rewritten as an
  `id-RSASSA-PSS` key carrying the hash, mask generation function and salt length, and
  OpenSSL pads accordingly; an ordinary RSA key from the provider is all that is configured.
- `PayloadFormat`, a template over `{body}`, `{method}`, `{url}`, `{timestamp}`, `{id}`,
  `{crc32}`, `{header:…}`, `{param:…}`, `{query:…}`, `{const:…}` and `{params}`, which is what
  makes the schemes in common use configuration rather than code.
  `{params}`, `{param:name}` and `Source="parameter"` mean the posted form fields alone,
  the scalar entries of `$_POST`; the query string stays reachable through `{url}`,
  `{query:name}` and `Source="query"`. The sender shows a scheme the decoded fields of a
  form-encoded body as the request parameters, per attempt, so a delivery signed with
  `{url}{params}` verifies through `TWebhookService` at the other end.
- `TWebhookEncoding` (raw, hex, base64, base64url, with decoding) and `TWebhookSource`
  (header, query, parameter).
- Security properties that were written down before the tag rather than after it, and are
  what the unit suite enforces: the body is neither read past `MaxBodySize` nor decoded
  before the method, size and signature checks; a declared `Content-Length` over the limit
  is refused with a 413 before the body is read; every keyed or public-key verifier throws
  when it has no secret or key, even for a request presenting no signature, so a
  misconfigured endpoint cannot look like a stream of forgeries; a JWS `alg`, an SNS
  `SignatureVersion` and an RFC 9421 `alg` are each required to appear in a list the
  application set; `Signature-Input` is parsed as RFC 8941 structured-field syntax, with a
  duplicate component or an unimplemented component parameter failing closed; a
  certificate URL named by a request is fetched only after a signature is presented, only
  when it matches the configured pattern, and only up to `CertificateMaxSize`; base64url
  decoding is strict; `TIpWebhookVerifier` walks a forwarded-for chain from the right past
  every trusted proxy and reads `:port`, `[v6]:port` and IPv4-mapped IPv6 as the address
  they name.
- `TWebhookService::onRefused`, raised once per delivery an endpoint refused, with the
  status the provider will see and the payload undecoded. `onWebhook` is raised only for
  accepted deliveries, so a handler on the accepted path cannot be shown a forgery.
- `TWebhookEndpoint::RequireVerifier`, which makes an endpoint with no verifier a
  configuration error at boot rather than an endpoint that accepts everything. An endpoint
  configuration carrying a child element other than `signature` is refused at boot, as is a
  PHP configuration whose `endpoint` children are a list or not arrays.
- `TWebhookEventParameter::getAccepted()`, `getPayloadDecoded()`, `getPayloadIsJson()` and
  `decodePayload()`; the body is decoded on first read, after verification.
- `TPublicKeyWebhookSignature::CertificateMaxSize` (int, default 65536), and PKCS#1
  `RSA PRIVATE KEY` / `RSA PUBLIC KEY` wrapped into the PSS structure so PSS padding works
  on OpenSSL 1.1; a PSS `Algorithm` OpenSSL cannot carry is refused as
  `webhooks_pss_digest_unsupported`.
- `TJwtWebhookSignature::RequireExpiry` (bool, default false): refuse a token without `exp`.
  A header carrying `crit` is refused; the `Bearer` scheme word is matched without regard to
  case.
- `THttpMessageWebhookSignature`: `@query-param;name="…"` (RFC 9421 §2.2.8) as a covered
  component on both sides; a header component covers every instance of a repeated header
  joined by `, `; `@authority` is lower case and omits a default port.
- `TWebhookSender::MaxRetryDelay`, the ceiling on the doubling backoff and on what a
  `Retry-After` is honored for (default 60 s); `parseRetryAfter()` reads a response's
  `Retry-After` in either RFC 9110 form. `FollowRedirects` is forced off on every delivery.
  Every target is built and validated before any is delivered to or enqueued, so a bad
  specification refuses the whole call with nothing sent or stored.
- `TWebhookTarget::setUrlValidator()` / `getUrlValidator()`: one process-wide check every
  target URL must pass, so an application can refuse private, loopback and link-local
  addresses. The class docblock has the example. A target's headers merge with the defaults
  case-insensitively.
- `TWebhookSender::ContainHandlerErrors` and `TWebhookDelivery::HandlerError`: an
  `onDelivered` or `onFailed` handler that throws is recorded on the delivery instead of
  propagated when the sender is asked to contain it, which a drain does for its run.
- `TDbWebhookQueue::prune($age, $limit)` removes at most `$limit` finished rows, oldest
  first, in chunks; `TWebhookPruneCronTask::BatchSize` passes the bound. `claim()` re-checks
  that a row is still due when stamping the lease, and `remove()` with an unclaimed item
  never deletes a row another runner holds. `TWebhookModule::drain()` honors `Retry-After`,
  capped at `QueueMaxRetryDelay`.
- `TWebhookQueueItem::MAX_DELIVERY_ID_LENGTH` and `MAX_EVENT_LENGTH`; a delivery id or event
  wider than its column is refused rather than truncated, and a payload or target
  specification that will not encode as JSON is refused before anything is queued.
- Outside Apache, `Content-Type` and `Content-Length` are restored to the headers a scheme
  sees, so an RFC 9421 signature covering either verifies under php-fpm as it does under
  Apache.

[Unreleased]: https://github.com/belisoful/prado-webhooks/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/belisoful/prado-webhooks/releases/tag/v0.1.0
