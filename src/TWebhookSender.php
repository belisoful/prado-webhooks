<?php

/**
 * TWebhookSender class file
 *
 * @author Brad Anderson <belisoful@icloud.com>
 * @link https://github.com/belisoful/prado-webhooks
 * @license https://github.com/belisoful/prado-webhooks/blob/main/LICENSE
 */

namespace Belisoful\Prado\Web\Webhooks;

use Belisoful\Prado\Web\Webhooks\Signature\IWebhookSigner;
use Belisoful\Prado\Web\Webhooks\Signature\TWebhookSignature;
use InvalidArgumentException;
use Prado\Exceptions\TInvalidDataValueException;
use Prado\IO\Async\TAsync;
use Prado\IO\Async\TFiberContext;
use Prado\IO\Http\TRequest;
use Prado\IO\HttpClient\THttpClient;
use Prado\IO\HttpClient\THttpClientException;
use Prado\IO\HttpClient\THttpClientOption;
use Prado\IO\TResourceUri;
use Prado\TApplicationComponent;
use Prado\TPropertyValue;
use Prado\Web\THttpHeaderName;
use Prado\Web\TMediaType;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Throwable;

/**
 * TWebhookSender class.
 *
 * The outbound half of the package: posts one payload to every target an application hands
 * it, signs each delivery, retries the failures that are worth retrying, and returns a
 * {@see \Belisoful\Prado\Web\Webhooks\TWebhookDelivery} per target.
 *
 * ```php
 * $deliveries = $sender->send($rows, ['invoice' => $invoice->toArray()], 'invoice.paid');
 * ```
 *
 * **Which failures are retried.** A 2xx is delivered and a 4xx is refused: the receiver
 * understood the request and will not like it any better the second time, so retrying it
 * only costs both ends. What is retried is everything that might be transient -- a
 * transport failure, and the statuses in {@see getRetryStatusCodes RetryStatusCodes}, which
 * are the transient 5xx -- 500, 502, 503 and 504 -- plus 408, 425 and 429. A 501 or a 505 is
 * a refusal rather than a hiccup, so neither is in the list. The delay doubles each time from
 * {@see getRetryDelay RetryDelay} up to {@see getMaxRetryDelay MaxRetryDelay}, and a
 * `Retry-After` on the response overrides it, because a receiver that says when to come
 * back has told you something the backoff is only guessing at. The same ceiling applies to
 * what a `Retry-After` asks for: a date hours out is not something to hold a request open
 * for.
 *
 * **Deliveries happen inside the request.** The sender posts when it is called, so a target
 * that is slow to answer is time the user's own request spends waiting: keep
 * {@see getTimeout Timeout} and {@see getMaxAttempts MaxAttempts} small enough that their
 * product is a delay a page can afford. Every delivery is announced through
 * {@see onSending}, {@see onDelivered}, and {@see onFailed}, and a handler of the first may
 * cancel a delivery outright, so an application that outgrows sending inline can record
 * the deliveries and drain them elsewhere without this class changing.
 *
 * @author Brad Anderson <belisoful@icloud.com>
 * @since 0.1.0
 */
class TWebhookSender extends TApplicationComponent
{
	/** @var string the product the default User-Agent names, before its version. */
	public const USER_AGENT_PRODUCT = 'PRADO-Webhooks';

	/** @var int[] the statuses worth trying again, by default. */
	public const DEFAULT_RETRY_STATUS_CODES = [408, 425, 429, 500, 502, 503, 504];

	/** @var int the longest wait between attempts, and the longest a `Retry-After` is honored for, in milliseconds. */
	public const MAX_RETRY_AFTER = 60000;

	/** @var int the highest power of two the backoff reaches before the ceiling alone bounds it. */
	private const MAX_BACKOFF_EXPONENT = 30;

	/** @var null|\Prado\IO\HttpClient\THttpClient the transport deliveries go over */
	private ?THttpClient $_httpClient = null;

	/** @var int the per-request timeout in seconds */
	private int $_timeout = 10;

	/** @var int how many times a delivery is attempted */
	private int $_maxAttempts = 3;

	/** @var int the first retry delay in milliseconds */
	private int $_retryDelay = 500;

	/** @var int the longest wait between attempts, in milliseconds */
	private int $_maxRetryDelay = self::MAX_RETRY_AFTER;

	/** @var bool whether a throwing delivery event handler is recorded rather than propagated */
	private bool $_containHandlerErrors = false;

	/** @var int[] the statuses worth trying again */
	private array $_retryStatusCodes = self::DEFAULT_RETRY_STATUS_CODES;

	/** @var null|string the User-Agent deliveries carry; null takes the default */
	private ?string $_userAgent = null;

	/** @var null|\Belisoful\Prado\Web\Webhooks\Signature\IWebhookSigner the signer a target without one uses */
	private ?IWebhookSigner $_signature = null;

	/**
	 * Delivers one payload to every target that wants it.
	 *
	 * Targets are whatever the application keeps them as -- see
	 * {@see \Belisoful\Prado\Web\Webhooks\TWebhookTarget::ensure} for the shorthands -- and
	 * a single target need not be wrapped in an array. Targets that are disabled, or that
	 * subscribe to other events, are skipped and produce no delivery.
	 *
	 * @param mixed $targets the targets, or one target.
	 * @param mixed $payload the payload, encoded per the target's content type.
	 * @param null|string $event the event name, sent as a header and matched against each
	 *   target's subscription.
	 * @throws \Prado\Exceptions\TConfigurationException when a target cannot be built.
	 * @throws \Prado\Exceptions\TInvalidDataValueException when the payload cannot be encoded.
	 * @return \Belisoful\Prado\Web\Webhooks\TWebhookDelivery[] one delivery per target that
	 *   wanted the event, in the order the targets were given.
	 */
	public function send(mixed $targets, mixed $payload, ?string $event = null): array
	{
		if ($targets instanceof TWebhookTarget || is_string($targets) || !is_iterable($targets)) {
			$targets = [$targets];
		}

		// Every target is built before any is delivered to. Built one at a time inside the
		// loop, a bad specification at position N would throw after 1..N-1 had already been
		// sent -- and their delivery records would be lost with the exception.
		$built = [];
		foreach ($targets as $spec) {
			$target = TWebhookTarget::ensure($spec);
			if ($target->getEnabled() && $target->acceptsEvent($event)) {
				$built[] = $target;
			}
		}

		$deliveries = [];
		foreach ($built as $target) {
			$deliveries[] = $this->deliver($target, $payload, $event);
		}

		return $deliveries;
	}

	/**
	 * Delivers one payload to one target, retrying as the policy allows.
	 * @param \Belisoful\Prado\Web\Webhooks\TWebhookTarget $target where to deliver.
	 * @param mixed $payload the payload.
	 * @param null|string $event the event name, when it has one.
	 * @param null|string $id the id the receiver is shown; one is minted when it is not
	 *   given. A queued delivery passes the id it was stored under, so every attempt the
	 *   queue makes over the following hours carries the same one.
	 * @throws \Prado\Exceptions\TInvalidDataValueException when the payload cannot be encoded.
	 * @return \Belisoful\Prado\Web\Webhooks\TWebhookDelivery the delivery, attempted or cancelled.
	 */
	public function deliver(TWebhookTarget $target, mixed $payload, ?string $event = null, ?string $id = null): TWebhookDelivery
	{
		$id ??= $this->newDeliveryId();
		$body = $this->encodePayload($payload, $target->getContentType());
		$delivery = new TWebhookDelivery($target, $id, $payload, $body, $event);
		$delivery->setHeaders(
			self::withDefaultHeader($target->buildHeaders($event, $id), THttpHeaderName::UserAgent, $this->getUserAgent())
		);

		$this->onSending($delivery);
		if ($delivery->getCancel()) {
			return $delivery;
		}

		$timeout = $target->getTimeout() ?: $this->_timeout;
		$attempts = $target->getMaxAttempts() ?: $this->_maxAttempts;
		$delay = $target->getRetryDelay() ?: $this->_retryDelay;
		$started = microtime(true);

		for ($attempt = 1; $attempt <= $attempts; $attempt++) {
			$delivery->setAttempts($attempt);
			$wait = $this->backoff($delay, $attempt);

			// Signed per attempt, not once: a timestamped scheme signs the moment it is
			// sent, and a signature made before a backoff would be stale by the time the
			// retry arrives.
			$headers = $this->signHeaders($target, $delivery, $this->requestUrl($target));

			try {
				$response = $this->sendRequest(
					new TRequest($target->getMethod(), $this->requestUrl($target), $headers, $delivery->getBody()),
					$timeout
				);
				$delivery->setResponse($response);
				if ($delivery->getSuccessful() || !$this->isRetryable($response->getStatusCode())) {
					break;
				}
				$wait = $this->retryAfter($response) ?? $wait;
			} catch (THttpClientException $e) {
				$delivery->setError($e->getMessage());
			} catch (InvalidArgumentException $e) {
				// A URL or a header no request can carry. It costs this delivery, not the ones
				// to the other targets, and trying it again would change nothing.
				$delivery->setError($e->getMessage());

				break;
			}

			if ($attempt < $attempts) {
				$this->pause((int) $wait);
			}
		}

		$delivery->setDuration(microtime(true) - $started);
		$this->raiseDeliveryEvents($delivery);

		return $delivery;
	}

	/**
	 * The URL a delivery is requested at, which is the one a scheme over the URL has to sign.
	 *
	 * The framework's request lowercases the scheme and the host, drops a default port and an
	 * empty query, and percent-encodes what a URL may not hold as it is, such as the brackets
	 * of `?tag[]=1`. The receiver sees the result and never the URL as the target wrote it.
	 * A fragment is not sent at all.
	 *
	 * @param \Belisoful\Prado\Web\Webhooks\TWebhookTarget $target the target.
	 * @return string the URL as it goes out, or the target's own when it cannot be parsed --
	 *   which the request then refuses, and the delivery records.
	 * @since 0.2.0
	 */
	protected function requestUrl(TWebhookTarget $target): string
	{
		try {
			return (string) (new TResourceUri($target->getUrl()))->withFragment('');
		} catch (InvalidArgumentException) {
			return $target->getUrl();
		}
	}

	/**
	 * Sends one signed request.
	 *
	 * The timeout and the refusal of redirects travel with the request as options rather than
	 * being set on the client: whatever a substituted client's own settings say, a 3xx is not
	 * followed to somewhere the subscriber did not name, and two deliveries interleaved on one
	 * client keep a timeout each. A compressed response is not asked for, because nothing here
	 * reads the body, and one that failed to decode would turn an accepted delivery into a
	 * failed attempt.
	 *
	 * @param \Psr\Http\Message\RequestInterface $request the request.
	 * @param int $timeout the timeout in seconds.
	 * @throws \Prado\IO\HttpClient\THttpClientException when no response arrives.
	 * @return \Psr\Http\Message\ResponseInterface the response, whatever its status.
	 * @since 0.2.0
	 */
	protected function sendRequest(RequestInterface $request, int $timeout): ResponseInterface
	{
		return $this->getHttpClient()->send($request, [
			THttpClientOption::TIMEOUT => $timeout,
			THttpClientOption::ALLOW_REDIRECTS => false,
			THttpClientOption::HTTP_ERRORS => false,
			THttpClientOption::DECODE_CONTENT => false,
		]);
	}

	/**
	 * Runs a callback with handler errors contained, for the current fiber only.
	 *
	 * {@see setContainHandlerErrors ContainHandlerErrors} is the sender's, and so every
	 * fiber's: a drain that turned it on and back off while another drain or an inline
	 * {@see send} ran in a second fiber would switch it under that one -- and a handler error
	 * after a 2xx would propagate, so an accepted delivery would be sent again. This scope
	 * lives in the fiber's {@see \Prado\IO\Async\TFiberContext}, so it covers what the
	 * callback delivers and nothing another fiber does in the meantime.
	 *
	 * @param callable $callback what to run.
	 * @throws \Throwable what the callback throws.
	 * @return mixed what the callback returns.
	 * @since 0.2.0
	 */
	public function containingHandlerErrors(callable $callback): mixed
	{
		$key = $this->containmentKey();
		$had = TFiberContext::has($key);
		$previous = TFiberContext::get($key);
		TFiberContext::set($key, true);
		try {
			return $callback();
		} finally {
			if ($had) {
				TFiberContext::set($key, $previous);
			} else {
				TFiberContext::remove($key);
			}
		}
	}

	/**
	 * @return bool whether a handler error is recorded rather than propagated, here: the
	 *   sender's {@see getContainHandlerErrors ContainHandlerErrors}, or a
	 *   {@see containingHandlerErrors} scope in the current fiber.
	 * @since 0.2.0
	 */
	protected function isContainingHandlerErrors(): bool
	{
		return $this->_containHandlerErrors || TFiberContext::get($this->containmentKey()) === true;
	}

	/**
	 * @return string the fiber context key of this sender's containment scope.
	 */
	private function containmentKey(): string
	{
		return self::class . '::containHandlerErrors#' . spl_object_id($this);
	}

	/**
	 * Raises {@see onDelivered} or {@see onFailed}, whichever the delivery earned.
	 *
	 * By the time this runs the request has been made and answered, so what a handler does
	 * cannot change whether the receiver has the delivery. With
	 * {@see getContainHandlerErrors ContainHandlerErrors} on, a handler that throws is
	 * recorded on the delivery as its {@see TWebhookDelivery::getHandlerError HandlerError}
	 * rather than propagated -- which is what a queue drain needs, so that an accepted
	 * delivery is not mistaken for a failed attempt and sent again. Off, which is the
	 * default, the exception propagates as it always has.
	 *
	 * @param \Belisoful\Prado\Web\Webhooks\TWebhookDelivery $delivery the delivery, attempted.
	 * @throws \Throwable what a handler threw, unless errors are being contained.
	 * @since 0.1.0
	 */
	protected function raiseDeliveryEvents(TWebhookDelivery $delivery): void
	{
		try {
			if ($delivery->getSuccessful()) {
				$this->onDelivered($delivery);
			} else {
				$this->onFailed($delivery);
			}
		} catch (Throwable $e) {
			if (!$this->isContainingHandlerErrors()) {
				throw $e;
			}
			$delivery->setHandlerError($e->getMessage());
		}
	}

	/**
	 * The wait before the next attempt, doubling from $delay and never above
	 * {@see getMaxRetryDelay MaxRetryDelay}.
	 *
	 * The exponent is capped before it is raised, not after: `2 ** 63` is already past what an
	 * integer holds, and PHP answers with a float that a cast turns into 0 -- at which point a
	 * retry that should have waited a minute waits nothing at all.
	 *
	 * @param int $delay the first retry delay in milliseconds.
	 * @param int $attempt the attempt just made, from 1.
	 * @return int how long to wait, in milliseconds.
	 * @since 0.1.0
	 */
	protected function backoff(int $delay, int $attempt): int
	{
		$exponent = min(max(0, $attempt - 1), self::MAX_BACKOFF_EXPONENT);

		return (int) min(max(0, $delay) * (2 ** $exponent), $this->_maxRetryDelay);
	}

	/**
	 * Adds the signature headers to a delivery's own.
	 * @param \Belisoful\Prado\Web\Webhooks\TWebhookTarget $target the target being delivered to.
	 * @param \Belisoful\Prado\Web\Webhooks\TWebhookDelivery $delivery the delivery.
	 * @param null|string $url the URL as it will be requested, or null for the target's own.
	 * @throws \Prado\Exceptions\TConfigurationException when the signer is not configured.
	 * @return array<string, string> the headers to send.
	 */
	protected function signHeaders(TWebhookTarget $target, TWebhookDelivery $delivery, ?string $url = null): array
	{
		$signer = $target->getSignature() ?? $this->_signature;
		$headers = $delivery->getHeaders();
		if ($signer === null) {
			return $headers;
		}

		// A scheme that signs a delivery id is given this delivery's own, so the id a
		// receiver deduplicates on is the same on every attempt. Left to itself the scheme
		// would mint a fresh one per attempt, and a retried delivery would look like a new
		// one. Anything already in the headers wins, so a target can still set its own. A
		// TFieldedWebhookSignature packs its id into the signature value rather than a
		// header, and reads it from here under the same IdName -- so a fielded scheme with
		// an IdField needs an IdName as well, or its packed id is minted per attempt.
		if ($signer instanceof TWebhookSignature && ($idName = $signer->getIdName()) !== null) {
			$headers = self::withDefaultHeader($headers, $idName, $delivery->getID());
		}

		// The signer is shown the whole outbound request, not just the body, because the
		// scheme on the other end may be one that signs the URL or the method. A
		// form-encoded body is also shown as the fields the receiver's PHP will parse it
		// into, so a scheme over {params} signs what a PRADO receiver computes; they are
		// decoded per attempt, after any handler has rewritten the body, and by the
		// Content-Type actually sent.
		$body = $delivery->getBody();
		$parameters = $this->isFormEncoded($headers, $target->getContentType()) ? $this->formParameters($body) : [];
		$request = new TWebhookRequest($target->getMethod(), $body, $headers, $url ?? $target->getUrl(), $parameters);

		return array_merge($headers, $signer->sign($request));
	}

	/**
	 * @param array<string, string> $headers the headers a delivery will be sent with.
	 * @param string $default the target's content type, for headers that name none.
	 * @return bool whether the body is form-encoded, by the content type actually sent.
	 * @since 0.1.0
	 */
	protected function isFormEncoded(array $headers, string $default): bool
	{
		$contentType = $default;
		foreach ($headers as $name => $value) {
			if (strcasecmp((string) $name, THttpHeaderName::ContentType) === 0) {
				$contentType = (string) $value;
				break;
			}
		}

		return str_starts_with(strtolower(trim($contentType)), TMediaType::FORM);
	}

	/**
	 * Decodes a form-encoded body into the fields a receiver's PHP finds in `$_POST`, which
	 * is what {@see TWebhookService::getRequestParameters()} hands a verifier there.
	 *
	 * Only scalar fields are kept, as the receiving side keeps only scalars: a nested
	 * field has no serialization the two sides agree on. A body with more pairs than
	 * `max_input_vars` reads as none rather than raising the warning the framework turns
	 * into an exception; a PHP receiver truncates such a body at the same limit, so it
	 * could not verify there in any case.
	 *
	 * @param string $body the form-encoded body.
	 * @return array<string, string> the scalar fields, as PHP parses them.
	 * @since 0.1.0
	 */
	protected function formParameters(string $body): array
	{
		if ($body === '') {
			return [];
		}
		$limit = (int) ini_get('max_input_vars');
		if ($limit > 0 && count(explode('&', $body)) > $limit) {
			return [];
		}
		parse_str($body, $fields);
		$parameters = [];
		foreach ($fields as $name => $value) {
			if (is_scalar($value)) {
				$parameters[(string) $name] = (string) $value;
			}
		}

		return $parameters;
	}

	/**
	 * Encodes a payload for the wire.
	 *
	 * A string is sent as it is, on the assumption that an application handing over bytes
	 * has its reasons; anything else is encoded as the content type asks.
	 *
	 * @param mixed $payload the payload.
	 * @param string $contentType the target's content type.
	 * @throws \Prado\Exceptions\TInvalidDataValueException when the payload cannot be encoded.
	 * @return string the request body.
	 */
	protected function encodePayload(mixed $payload, string $contentType): string
	{
		if (is_string($payload)) {
			return $payload;
		}
		if (str_starts_with(strtolower($contentType), TMediaType::FORM)) {
			if (!is_array($payload) && !is_object($payload)) {
				throw new TInvalidDataValueException('webhooks_payload_form_invalid', get_debug_type($payload));
			}

			return http_build_query($payload);
		}

		$body = json_encode($payload);
		if ($body === false) {
			throw new TInvalidDataValueException('webhooks_payload_invalid', json_last_error_msg());
		}

		return $body;
	}

	/**
	 * Adds a header unless one by that name, in any case, is already present.
	 *
	 * Header names are case-insensitive on the wire, and {@see TWebhookTarget::buildHeaders}
	 * merges a target's own that way; a `+` here would send `user-agent` and `User-Agent`
	 * both.
	 *
	 * @param array<string, string> $headers the headers so far.
	 * @param string $name the header to add.
	 * @param string $value its value.
	 * @return array<string, string> the headers, with the addition when none matched.
	 */
	protected static function withDefaultHeader(array $headers, string $name, string $value): array
	{
		foreach (array_keys($headers) as $present) {
			if (strcasecmp((string) $present, $name) === 0) {
				return $headers;
			}
		}
		$headers[$name] = $value;

		return $headers;
	}

	/**
	 * Says whether a status is one worth attempting again.
	 *
	 * Public so the queue can apply the same policy across hours that this class applies
	 * across seconds: a delivery refused with a 4xx is not sent again from either.
	 *
	 * @param int $statusCode the status the target answered with.
	 * @return bool whether the delivery is worth attempting again.
	 * @since 0.1.0
	 */
	public function isRetryable(int $statusCode): bool
	{
		return in_array($statusCode, $this->_retryStatusCodes, true);
	}

	/**
	 * Reads a `Retry-After` as a delay, when the response gives one this package can use.
	 * @param \Psr\Http\Message\ResponseInterface $response the response.
	 * @return null|int the delay in milliseconds, capped at {@see getMaxRetryDelay
	 *   MaxRetryDelay}, or null when the header is absent or unreadable.
	 */
	protected function retryAfter(ResponseInterface $response): ?int
	{
		$delay = $this->parseRetryAfter($response);

		return $delay === null ? null : min($delay, $this->_maxRetryDelay);
	}

	/**
	 * Reads what a response's `Retry-After` asks for, before any ceiling is applied.
	 *
	 * Both forms of RFC 9110 §10.2.3 are read: a number of seconds, and an HTTP-date, which
	 * becomes the time from now until then. A date already past, or a negative number, is
	 * a request to come back now rather than a wait of less than nothing. The cap is the
	 * caller's, because it differs by caller: a request being held open has
	 * {@see getMaxRetryDelay MaxRetryDelay}, and a queue spreading attempts over hours has
	 * its own.
	 *
	 * @param \Psr\Http\Message\ResponseInterface $response the response.
	 * @return null|int the delay in milliseconds, at least 0, or null when the header is
	 *   absent or neither a number nor a date.
	 * @since 0.1.0
	 */
	public function parseRetryAfter(ResponseInterface $response): ?int
	{
		$header = trim($response->getHeaderLine(THttpHeaderName::RetryAfter));
		if ($header === '') {
			return null;
		}
		if (is_numeric($header)) {
			// A float past the int range casts to something platform-defined -- 0 on x86-64
			// -- which would turn "wait forever" into "retry now". Saturate instead; every
			// caller caps the result anyway. The threshold leaves the product well inside
			// the range, since a float this close to PHP_INT_MAX rounds to just past it.
			$seconds = (float) $header;
			if ($seconds >= PHP_INT_MAX / 2000) {
				return PHP_INT_MAX;
			}

			return max(0, (int) ($seconds * 1000));
		}
		$at = strtotime($header);
		if ($at === false) {
			return null;
		}
		// The same saturation as the seconds form: `@99999999999999999` is a date strtotime
		// reads, and its distance from now times a thousand is past what an int holds.
		$seconds = max(0, $at - time());
		if ($seconds >= intdiv(PHP_INT_MAX, 1000)) {
			return PHP_INT_MAX;
		}

		return $seconds * 1000;
	}

	/**
	 * Waits between attempts. Overriding this is how a test runs the retry policy without
	 * spending the wall clock on it.
	 *
	 * The wait is {@see \Prado\IO\Async\TAsync::sleep()}, the framework's one pause: from
	 * the main fiber it runs the event loop until the timer fires, and from a worker fiber
	 * -- a send started with `TAsync::run()`, or from a cron task -- it yields, so a backoff
	 * holds this delivery and nothing else. A `usleep` here would hold every fiber in the
	 * process for the length of the backoff. The request itself yields in a worker fiber too,
	 * where the client chooses its own handler.
	 *
	 * @param int $milliseconds how long to wait; nothing or less waits not at all.
	 */
	protected function pause(int $milliseconds): void
	{
		TAsync::sleep($milliseconds / 1000);
	}

	/**
	 * @return string a new delivery id, unique enough for a receiver to deduplicate on.
	 */
	protected function newDeliveryId(): string
	{
		return bin2hex(random_bytes(16));
	}

	/**
	 * Raises the `OnSending` event, once per delivery, before the first attempt.
	 * @param \Belisoful\Prado\Web\Webhooks\TWebhookDelivery $delivery the delivery, still editable.
	 */
	public function onSending(TWebhookDelivery $delivery): void
	{
		$this->raiseEvent('onSending', $this, $delivery);
	}

	/**
	 * Raises the `OnDelivered` event, once per delivery the target accepted.
	 * @param \Belisoful\Prado\Web\Webhooks\TWebhookDelivery $delivery the delivery.
	 */
	public function onDelivered(TWebhookDelivery $delivery): void
	{
		$this->raiseEvent('onDelivered', $this, $delivery);
	}

	/**
	 * Raises the `OnFailed` event, once per delivery that ran out of attempts.
	 * @param \Belisoful\Prado\Web\Webhooks\TWebhookDelivery $delivery the delivery, whose
	 *   {@see TWebhookDelivery::getStatusText StatusText} says how it ended.
	 */
	public function onFailed(TWebhookDelivery $delivery): void
	{
		$this->raiseEvent('onFailed', $this, $delivery);
	}

	/**
	 * @return \Prado\IO\HttpClient\THttpClient the transport deliveries go over, created on
	 *   first use. It uses cURL where the extension is loaded and sockets otherwise.
	 */
	public function getHttpClient(): THttpClient
	{
		if ($this->_httpClient === null) {
			$this->_httpClient = new THttpClient();
			$this->_httpClient->setFollowRedirects(false);
		}

		return $this->_httpClient;
	}

	/**
	 * Sets the transport, which is how a test delivers without a network and how an
	 * application substitutes a client of its own.
	 *
	 * Whatever the client's own `FollowRedirects` says, deliveries do not follow redirects:
	 * {@see sendRequest} refuses them with every request, because following a 3xx would post
	 * the signed body somewhere the subscriber did not name. That option is the framework
	 * client's, which is why another PSR-18 client is not accepted here.
	 *
	 * @param null|\Prado\IO\HttpClient\THttpClient $value the transport, or null to build the
	 *   default again on next use.
	 */
	public function setHttpClient(?THttpClient $value): void
	{
		$this->_httpClient = $value;
	}

	/**
	 * @return int the per-request timeout in seconds. Defaults to 10.
	 */
	public function getTimeout(): int
	{
		return $this->_timeout;
	}

	/**
	 * @param mixed $value the timeout in seconds. This bounds one attempt, so the worst case
	 *   for a target is roughly this times {@see getMaxAttempts MaxAttempts}.
	 */
	public function setTimeout($value): void
	{
		$this->_timeout = max(1, TPropertyValue::ensureInteger($value));
	}

	/**
	 * @return int how many times a delivery is attempted. Defaults to 3.
	 */
	public function getMaxAttempts(): int
	{
		return $this->_maxAttempts;
	}

	/**
	 * @param mixed $value the attempt count, including the first; 1 disables retrying.
	 */
	public function setMaxAttempts($value): void
	{
		$this->_maxAttempts = max(1, TPropertyValue::ensureInteger($value));
	}

	/**
	 * @return int the first retry delay in milliseconds. Defaults to 500.
	 */
	public function getRetryDelay(): int
	{
		return $this->_retryDelay;
	}

	/**
	 * @param mixed $value the first retry delay in milliseconds; it doubles on each further
	 *   attempt.
	 */
	public function setRetryDelay($value): void
	{
		$this->_retryDelay = max(0, TPropertyValue::ensureInteger($value));
	}

	/**
	 * @return int the longest wait between attempts, in milliseconds. Defaults to
	 *   {@see MAX_RETRY_AFTER}.
	 * @since 0.1.0
	 */
	public function getMaxRetryDelay(): int
	{
		return $this->_maxRetryDelay;
	}

	/**
	 * Sets the ceiling on the wait between attempts, which bounds both the doubling backoff
	 * and what a `Retry-After` is honored for. Deliveries happen inside a request, so this
	 * is the longest a page ever waits for one target between two attempts.
	 * @param mixed $value the ceiling in milliseconds; at least 1.
	 * @since 0.1.0
	 */
	public function setMaxRetryDelay($value): void
	{
		$this->_maxRetryDelay = max(1, TPropertyValue::ensureInteger($value));
	}

	/**
	 * @return bool whether a delivery event handler that throws is recorded on the delivery
	 *   rather than propagated. Defaults to false.
	 * @since 0.1.0
	 */
	public function getContainHandlerErrors(): bool
	{
		return $this->_containHandlerErrors;
	}

	/**
	 * Sets whether an exception from an {@see onDelivered} or {@see onFailed} handler is
	 * contained. On, the delivery carries it as its
	 * {@see TWebhookDelivery::getHandlerError HandlerError} and {@see deliver} returns
	 * normally; off, it propagates. This is the sender-wide setting, for every fiber;
	 * {@see TWebhookModule::drain} contains handler errors for its own run through
	 * {@see containingHandlerErrors} instead, because the request has already been made by
	 * the time a handler runs, and an accepted delivery that looked like a failed attempt
	 * would be sent again.
	 * @param mixed $value whether to contain handler errors.
	 * @since 0.1.0
	 */
	public function setContainHandlerErrors($value): void
	{
		$this->_containHandlerErrors = TPropertyValue::ensureBoolean($value);
	}

	/**
	 * @return int[] the statuses worth trying again. Defaults to
	 *   {@see DEFAULT_RETRY_STATUS_CODES}.
	 */
	public function getRetryStatusCodes(): array
	{
		return $this->_retryStatusCodes;
	}

	/**
	 * @param mixed $value the statuses, as an array or a comma separated list.
	 */
	public function setRetryStatusCodes($value): void
	{
		$codes = is_array($value) ? $value : explode(',', TPropertyValue::ensureString($value));
		$this->_retryStatusCodes = array_values(array_filter(array_map(
			static fn ($code) => (int) trim((string) $code),
			$codes
		)));
	}

	/**
	 * @return string the User-Agent deliveries carry. Defaults to
	 *   {@see getDefaultUserAgent}.
	 */
	public function getUserAgent(): string
	{
		return $this->_userAgent ?? self::getDefaultUserAgent();
	}

	/**
	 * @param mixed $value the User-Agent, which is what a receiver's logs will show this
	 *   application as. An empty value goes back to the default rather than sending no
	 *   product at all.
	 */
	public function setUserAgent($value): void
	{
		$agent = TPropertyValue::ensureString($value ?? '');
		$this->_userAgent = $agent === '' ? null : $agent;
	}

	/**
	 * The default User-Agent: the product, then the version this package is running at.
	 *
	 * Computed rather than written down, so a release does not leave a stale number in a
	 * header that receivers log. See {@see TWebhookModule::getVersion}.
	 *
	 * @return string the default User-Agent.
	 */
	public static function getDefaultUserAgent(): string
	{
		return self::USER_AGENT_PRODUCT . '/' . TWebhookModule::getVersion();
	}

	/**
	 * @return null|\Belisoful\Prado\Web\Webhooks\Signature\IWebhookSigner the signer used for
	 *   targets that carry none of their own.
	 */
	public function getSignature(): ?IWebhookSigner
	{
		return $this->_signature;
	}

	/**
	 * Sets the signer for targets that carry none. Useful when every subscriber shares one
	 * secret; a per-subscriber secret belongs on the target instead, so that one subscriber
	 * cannot forge a delivery to another.
	 * @param null|\Belisoful\Prado\Web\Webhooks\Signature\IWebhookSigner $value the signer.
	 */
	public function setSignature(?IWebhookSigner $value): void
	{
		$this->_signature = $value;
	}
}
