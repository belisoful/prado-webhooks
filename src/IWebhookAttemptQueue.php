<?php

/**
 * IWebhookAttemptQueue interface file
 *
 * @author Brad Anderson <belisoful@icloud.com>
 * @link https://github.com/belisoful/prado-webhooks
 * @license https://github.com/belisoful/prado-webhooks/blob/main/LICENSE
 */

namespace Belisoful\Prado\Web\Webhooks;

/**
 * IWebhookAttemptQueue interface.
 *
 * A queue that is told when each attempt starts, rather than only when a batch is claimed
 * and when a delivery is finished with.
 *
 * {@see claim} leases a whole batch, and the deliveries in it are then sent one after
 * another. Without {@see begin} the lease and the attempt belong to the batch: a runner that
 * dies on its first delivery cannot be told from one that died on its last, and a runner
 * whose lease ran out while one receiver was slow goes on to send deliveries another runner
 * has already taken. With it, each delivery is confirmed, counted and leased afresh just
 * before it is sent.
 *
 * It is an interface of its own so that a queue written against {@see IWebhookQueue} alone
 * keeps working. {@see TWebhookModule::drain} uses it where the queue has it. A queue several
 * runners share should have it.
 *
 * @author Brad Anderson <belisoful@icloud.com>
 * @since 0.2.0
 */
interface IWebhookAttemptQueue extends IWebhookQueue
{
	/**
	 * Confirms that a claimed delivery is still the caller's, counts the attempt about to be
	 * made, and leases the delivery for that attempt.
	 *
	 * The three have to be one atomic step. The attempt is counted in the store before it is
	 * made, so one that kills its runner is counted all the same. The item's own
	 * {@see TWebhookQueueItem::getAttempts Attempts} stays the number made before this one:
	 * the caller adds the attempt when it reports how it went, and what it reports is what is
	 * stored.
	 *
	 * @param \Belisoful\Prado\Web\Webhooks\TWebhookQueueItem $item the claimed delivery.
	 * @param int $leaseSeconds how long the lease lasts from now. It has to outlast one
	 *   attempt, not the batch.
	 * @throws \Prado\Exceptions\TConfigurationException when the queue is not usable.
	 * @return bool whether the delivery may be sent. False means another runner has it, or
	 *   has finished it, and the caller must leave it alone.
	 */
	public function begin(TWebhookQueueItem $item, int $leaseSeconds): bool;
}
