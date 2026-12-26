package io.github.hannescoetzee.wazuhagent.protocol

/**
 * Rejects manager messages that were already received. The session key and IV never change, so
 * without this a recorded ack or active response could be played back to the agent.
 *
 * The manager numbers everything it sends from one persistent counter, but sends from several
 * threads, so a message may arrive slightly out of order. Within [WINDOW] of the newest message
 * an older number is accepted once. Numbers at or below the one loaded from [store] never are.
 */
class ReceiverCounter(private val store: CounterStore) {
    private val floor: Long = store.load()?.let(::position) ?: -1
    private var newest: Long = floor
    private val seen = java.util.TreeSet<Long>()

    @Synchronized
    fun accept(value: CounterValue): Boolean {
        val at = position(value)
        if (at <= floor || at <= newest - WINDOW || !seen.add(at)) return false
        if (at > newest) {
            newest = at
            seen.headSet(newest - WINDOW, true).clear()
            store.save(value)
        }
        return true
    }

    /** The local part has four digits and wraps into the global part. */
    private fun position(value: CounterValue): Long = value.global * 10_000 + value.local

    private companion object {
        const val WINDOW = 256L
    }
}
