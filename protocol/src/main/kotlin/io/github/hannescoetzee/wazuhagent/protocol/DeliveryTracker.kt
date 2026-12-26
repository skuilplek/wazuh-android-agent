package io.github.hannescoetzee.wazuhagent.protocol

/**
 * Tells which events the manager has received during one session. The manager acks keepalives,
 * not events. TCP keeps the order, so the ack for a keepalive also covers every event written
 * before it. A successful write alone proves nothing: it only reaches the local socket buffer.
 *
 * Acks carry no id and are matched to keepalives in order. If the manager skips one, later
 * events are confirmed late, never early.
 */
class DeliveryTracker {
    private var sinceKeepalive = ArrayList<Long>()
    private val awaitingAck = ArrayDeque<List<Long>>()

    /** Call after the event was written. */
    @Synchronized
    fun sent(id: Long) {
        sinceKeepalive.add(id)
    }

    /** Call before the keepalive is written. */
    @Synchronized
    fun keepaliveSending() {
        awaitingAck.addLast(sinceKeepalive)
        sinceKeepalive = ArrayList()
    }

    /** Ids the ack confirms. The ack of the startup message comes before any keepalive and confirms none. */
    @Synchronized
    fun acked(): List<Long> = awaitingAck.removeFirstOrNull().orEmpty()

    /** True when events were written that no keepalive covers yet. */
    @Synchronized
    fun needsKeepalive(): Boolean = sinceKeepalive.isNotEmpty()

    @Synchronized
    fun unconfirmed(): Int = sinceKeepalive.size + awaitingAck.sumOf { it.size }
}
