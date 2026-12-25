<?php

/**
 * WebhookTestHttpClient class file
 *
 * @author Brad Anderson <belisoful@icloud.com>
 * @link https://github.com/belisoful/prado-webhooks
 * @license https://github.com/belisoful/prado-webhooks/blob/main/LICENSE
 */

use Prado\IO\Http\TResponse;
use Prado\IO\HttpClient\IHttpHandler;
use Prado\IO\HttpClient\THttpClient;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * An HTTP client that answers from a script and records what it was asked.
 *
 * Only the transport is replaced, through the framework's own handler interface, so the
 * client's real redirect handling and defaults run: a test sees the request that would have
 * gone out.
 *
 * @author Brad Anderson <belisoful@icloud.com>
 * @since 0.2.0
 */
class WebhookTestHttpClient extends THttpClient
{
	/** @var array<int, array{method: string, url: string, headers: array<string, string>, body: string, options: array}> */
	public array $requests = [];

	/** @var array<int, ResponseInterface|Throwable> answers, in order; the last one repeats */
	public array $answers = [];

	public function __construct()
	{
		parent::__construct();
		$this->setHandler(new class (fn (RequestInterface $request, array $options) => $this->respond($request, $options)) implements IHttpHandler {
			public function __construct(private Closure $_respond)
			{
			}

			public static function getIsAvailable(): bool
			{
				return true;
			}

			public function handle(RequestInterface $request, array $options = []): ResponseInterface
			{
				return ($this->_respond)($request, $options);
			}
		});
	}

	/** Answers one request. A subclass overrides this to do something on the way. */
	protected function respond(RequestInterface $request, array $options): ResponseInterface
	{
		$headers = [];
		foreach (array_keys($request->getHeaders()) as $name) {
			$headers[$name] = $request->getHeaderLine((string) $name);
		}
		$this->requests[] = [
			'method' => $request->getMethod(),
			'url' => (string) $request->getUri(),
			'headers' => $headers,
			'body' => (string) $request->getBody(),
			'options' => $options,
		];

		$answer = count($this->answers) > 1 ? array_shift($this->answers) : ($this->answers[0] ?? null);
		if ($answer instanceof Throwable) {
			throw $answer;
		}

		return $answer ?? new TResponse(200);
	}

	/** @return string[] the URLs asked for, in order. */
	public function urls(): array
	{
		return array_column($this->requests, 'url');
	}
}
