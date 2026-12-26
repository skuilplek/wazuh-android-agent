package io.github.hannescoetzee.wazuhagent.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Runs sessions against a local socket that plays the manager. */
class AgentConnectionTest {
    private val key = AgentKey("001", "pixel", "any", "00112233445566778899aabbccddeeff")
    private val codec = MessageCodec(key)
    private val lock = """#!-execd {"command":"android-lock0"}"""

    private fun ack(global: Long, local: Int) = codec.encode("#!-agent ack ", CounterValue(global, local))

    private fun connection(port: Int, received: ReceiverCounter, listener: AgentConnection.Listener) = AgentConnection(
        "127.0.0.1", port, key, SenderCounter(InMemoryCounterStore()),
        AgentIdentity("pixel", "5.15", "AP2A", "aarch64", "14"), listener, ackTimeoutMs = 5_000, received = received,
    )

    private fun <T> withManager(play: (Socket) -> Unit, client: (Int) -> T): T =
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            thread(isDaemon = true) { runCatching { server.accept().use(play) } }
            client(server.localPort)
        }

    @Test
    fun replayedCommandIsDroppedAndNewOnesStillRun() {
        val events = LinkedBlockingQueue<String>()
        val command = codec.encode(lock, CounterValue(1, 2))
        withManager({ socket ->
            val out = socket.getOutputStream()
            TcpFraming.read(socket.getInputStream())
            TcpFraming.write(out, ack(1, 1))
            TcpFraming.write(out, command)
            TcpFraming.write(out, command)
            TcpFraming.write(out, codec.encode(lock, CounterValue(1, 3)))
            socket.getInputStream().readBytes()
        }) { port ->
            connection(port, ReceiverCounter(InMemoryCounterStore()), object : AgentConnection.Listener {
                override fun onExec(payload: String) { events.add("exec") }
                override fun onReplayRejected() { events.add("rejected") }
            }).use {
                it.connect()
                assertEquals(listOf("exec", "rejected", "exec"), List(3) { events.poll(5, TimeUnit.SECONDS) })
            }
        }
    }

    @Test
    fun recordedAckCannotOpenASession() {
        val recorded = ack(1, 1)
        val received = ReceiverCounter(InMemoryCounterStore(CounterValue(1, 1)))
        withManager({ socket ->
            TcpFraming.read(socket.getInputStream())
            TcpFraming.write(socket.getOutputStream(), recorded)
            socket.getInputStream().readBytes()
        }) { port ->
            connection(port, received, object : AgentConnection.Listener {}).use {
                assertThrows(ProtocolException::class.java) { it.connect() }
                assertTrue(!it.isConnected)
            }
        }
    }

    @Test
    fun keepaliveAckConfirmsTheEventsBeforeIt() {
        val tracker = DeliveryTracker()
        val confirmed = LinkedBlockingQueue<List<Long>>()
        withManager({ socket ->
            var local = 1
            while (true) {
                val text = codec.decode(TcpFraming.read(socket.getInputStream()) ?: break).text
                // Like remoted: startup and keepalives are acked, events are not.
                if (text.startsWith("#!-")) TcpFraming.write(socket.getOutputStream(), ack(1, local++))
            }
        }) { port ->
            connection(port, ReceiverCounter(InMemoryCounterStore()), object : AgentConnection.Listener {
                override fun onAck() { confirmed.add(tracker.acked()) }
            }).use {
                it.connect()
                assertEquals(emptyList<Long>(), confirmed.poll(5, TimeUnit.SECONDS))
                it.sendEvent("android", "{}")
                tracker.sent(7)
                assertEquals(null, confirmed.poll(200, TimeUnit.MILLISECONDS))
                tracker.keepaliveSending()
                it.sendKeepalive(emptyMap(), "x")
                assertEquals(listOf(7L), confirmed.poll(5, TimeUnit.SECONDS))
            }
        }
    }
}
