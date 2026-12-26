// SPDX-FileCopyrightText: 2026 ybblab
// SPDX-License-Identifier: Apache-2.0
// Adapted from DomainVpnService.kt in Jiumi (https://github.com/ybblab/Jiumi). See NOTICE.

package io.github.hannescoetzee.wazuhagent.dns

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.OsConstants
import androidx.annotation.RequiresApi
import io.github.hannescoetzee.wazuhagent.collectors.AgentLog
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Records which app looks up which name. This is a VPN that carries nothing but DNS: its only
 * route is a private DNS address the phone is told to use, so all other traffic goes out as
 * before, without passing through this app. Each query goes unchanged to the DNS servers of the
 * network the phone is on, and the answer is handed back unchanged.
 *
 * The agent itself is left out, so its connection to the manager never depends on this.
 */
@RequiresApi(Build.VERSION_CODES.Q)
class DnsRecorderService : VpnService() {
    private val stateLock = Any()
    private var tun: ParcelFileDescriptor? = null
    private var output: FileOutputStream? = null
    private var reader: Thread? = null
    private var tcpEndpoint: DnsTcp? = null

    /** One thread per query in flight, because each waits on the network. Past [MAX_IN_FLIGHT] a query is dropped and the app asks again. */
    private val pool = ThreadPoolExecutor(4, MAX_IN_FLIGHT, 30, TimeUnit.SECONDS, SynchronousQueue(), ThreadPoolExecutor.AbortPolicy())
    private val scheduler = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "dns-recorder-timer").apply { isDaemon = true } }
    private lateinit var connectivity: ConnectivityManager
    private val networks = ConcurrentHashMap<Network, Pair<NetworkCapabilities?, LinkProperties?>>()

    private data class Upstream(val network: Network? = null, val servers: List<InetAddress> = emptyList())
    @Volatile private var upstream = Upstream()

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            networks[network] = caps to (networks[network]?.second ?: connectivity.getLinkProperties(network))
            chooseUpstream()
        }

        override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
            networks[network] = (networks[network]?.first ?: connectivity.getNetworkCapabilities(network)) to lp
            chooseUpstream()
        }

        override fun onLost(network: Network) {
            networks.remove(network)
            chooseUpstream()
        }
    }

    /** The DNS servers of the network the phone would use: validated Wi-Fi first, then any validated network, then any. */
    private fun chooseUpstream() {
        val best = networks.entries
            .filter { it.value.second?.dnsServers?.isNotEmpty() == true }
            .maxByOrNull { (_, state) ->
                val caps = state.first
                val validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                val wifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
                (if (validated) 2 else 0) + (if (wifi) 1 else 0)
            }
        upstream = Upstream(best?.key, best?.value?.second?.dnsServers.orEmpty())
        DnsRecording.networkNow.value = best?.key
        DnsRecording.bypassedNow.value = best?.value?.second?.privateDnsServerName != null
    }

    override fun onCreate() {
        super.onCreate()
        connectivity = getSystemService(ConnectivityManager::class.java)
        connectivity.registerNetworkCallback(
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(),
            networkCallback,
        )
        scheduler.scheduleWithFixedDelay({ runCatching { flush() } }, FLUSH_SECONDS, FLUSH_SECONDS, TimeUnit.SECONDS)
        instance = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val open = DnsRecording.isEnabled(this) && synchronized(stateLock) { tun != null || establishLocked() }
        if (!open) {
            stopNow()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    private fun establishLocked(): Boolean {
        val fd = runCatching {
            Builder()
                .setMtu(MTU)
                .setSession("Wazuh Agent DNS recording")
                .addAddress(VPN_ADDRESS, 32)
                .addDnsServer(DNS_ADDRESS)
                .addRoute(DNS_ADDRESS, 32)
                // Without this Android blocks IPv6 for every app while an IPv4-only VPN is up.
                .allowFamily(OsConstants.AF_INET6)
                .addDisallowedApplication(packageName)
                .setBlocking(true)
                .setMetered(false)
                .establish()
        }.onFailure { AgentLog.error("DNS recording could not start", it) }.getOrNull() ?: return false
        tun = fd
        output = FileOutputStream(fd.fileDescriptor)
        val input = FileInputStream(fd.fileDescriptor)
        val tcp = DnsTcp(SystemClock::elapsedRealtime, ::writePacket, ::answerTcp)
        tcpEndpoint = tcp
        reader = Thread({ readLoop(input, tcp) }, "dns-recorder").apply { start() }
        DnsRecording.runningNow.value = true
        return true
    }

    private fun readLoop(input: FileInputStream, tcp: DnsTcp) {
        val buffer = ByteArray(MAX_PACKET)
        while (!Thread.currentThread().isInterrupted) {
            val n = runCatching { input.read(buffer) }.getOrElse { return }
            if (n < 0) return
            if (n == 0) continue
            val datagram = DnsPacket.readUdp4(buffer, n)
            if (datagram != null) {
                if (datagram.dstPort == 53 && datagram.dst.contentEquals(DNS_IP_BYTES) && DnsPacket.isQuery(datagram.payload)) {
                    submit { answerUdp(datagram) }
                }
            } else {
                DnsPacket.readTcp4(buffer, n)?.takeIf { it.dstPort == 53 && it.dst == DNS_IP }?.let {
                    tcp.receive(it)
                    armTcpTick(tcp)
                }
            }
        }
    }

    private val tcpTickArmed = AtomicBoolean(false)

    /** Runs the retransmit timer only while a TCP lookup is open, so an idle phone is not woken for it. */
    private fun armTcpTick(tcp: DnsTcp) {
        if (!tcp.hasConnections || !tcpTickArmed.compareAndSet(false, true)) return
        runCatching {
            scheduler.schedule({
                tcpTickArmed.set(false)
                if (tcpEndpoint === tcp) {
                    tcp.tick()
                    armTcpTick(tcp)
                }
            }, TCP_TICK_MS, TimeUnit.MILLISECONDS)
        }.onFailure { tcpTickArmed.set(false) }
    }

    private fun submit(task: () -> Unit): Boolean = try {
        pool.execute { runCatching(task) }
        true
    } catch (_: RejectedExecutionException) {
        false
    }

    private fun writePacket(packet: ByteArray) {
        runCatching { synchronized(stateLock) { output?.write(packet) } }
    }

    private fun answerUdp(q: DnsPacket.Datagram) {
        val uid = ownerOf(OsConstants.IPPROTO_UDP, q.src, q.srcPort, q.dst, q.dstPort)
        val reply = forward(q.payload)
        if (reply != null) {
            val payload = if (reply.size <= DnsPacket.udpLimit(q.payload, MTU)) reply
            else DnsPacket.errorReply(q.payload, 0, truncated = true)
            writePacket(DnsPacket.writeUdp4(q.dst, q.dstPort, q.src, q.srcPort, payload))
        }
        record(uid, q.payload)
    }

    private fun answerTcp(peer: DnsPacket.TcpSegment, message: ByteArray, complete: (ByteArray?) -> Unit) {
        val accepted = DnsPacket.isQuery(message) && submit {
            val uid = ownerOf(
                OsConstants.IPPROTO_TCP, DnsPacket.address(peer.src), peer.srcPort, DnsPacket.address(peer.dst), peer.dstPort,
            )
            val current = upstream
            complete(current.servers.take(2).firstNotNullOfOrNull { runCatching { askTcp(it, current.network, message) }.getOrNull() })
            record(uid, message)
        }
        if (!accepted) complete(null)
    }

    private fun record(uid: Int, message: ByteArray) {
        val name = DnsPacket.readMessage(message)?.name ?: return
        // Reverse lookups name an address, not a place an app goes.
        if (name.isEmpty() || name.endsWith(".arpa")) return
        if (pending.add(uid, name, System.currentTimeMillis()) >= FLUSH_AT) submit { flush() }
    }

    private val pending = PendingLookups()

    private fun flush() {
        val batch = pending.take()
        if (batch.isNotEmpty()) DnsRecording.store(this, batch)
    }

    /** The system resolver asks from a socket owned by the app it asks for. */
    private fun ownerOf(protocol: Int, src: ByteArray, srcPort: Int, dst: ByteArray, dstPort: Int): Int = runCatching {
        connectivity.getConnectionOwnerUid(
            protocol, InetSocketAddress(InetAddress.getByAddress(src), srcPort), InetSocketAddress(InetAddress.getByAddress(dst), dstPort),
        )
    }.getOrDefault(-1)

    /** Asks the network's first two servers at once and takes the first answer, over TCP when it did not fit in UDP. */
    private fun forward(query: ByteArray): ByteArray? {
        val current = upstream
        val targets = current.servers.take(2)
        if (targets.isEmpty()) return null
        val (server, reply) = runCatching { askUdp(targets, current.network, query) }.getOrNull() ?: return null
        val truncated = DnsPacket.readMessage(reply)?.truncated == true
        return if (truncated) runCatching { askTcp(server, current.network, query) }.getOrNull() ?: reply else reply
    }

    private fun askUdp(targets: List<InetAddress>, network: Network?, query: ByteArray): Pair<InetAddress, ByteArray>? =
        DatagramSocket().use { socket ->
            network?.bindSocket(socket)
            protect(socket)
            fun send() = targets.forEach { runCatching { socket.send(DatagramPacket(query, query.size, it, 53)) } }
            send()
            val buffer = ByteArray(MAX_DNS)
            val start = SystemClock.elapsedRealtime()
            var resent = false
            while (true) {
                val elapsed = SystemClock.elapsedRealtime() - start
                if (elapsed >= UDP_TIMEOUT_MS) return null
                if (!resent && elapsed >= RESEND_MS) {
                    send()
                    resent = true
                }
                socket.soTimeout = ((if (resent) UDP_TIMEOUT_MS else RESEND_MS) - elapsed).toInt().coerceAtLeast(1)
                val packet = DatagramPacket(buffer, buffer.size)
                try {
                    socket.receive(packet)
                } catch (_: SocketTimeoutException) {
                    continue
                }
                // Only the answer to this query, from a server it was sent to.
                val from = packet.address
                if (packet.port == 53 && from in targets && DnsPacket.isAnswerTo(query, buffer, packet.length)) {
                    return from to buffer.copyOf(packet.length)
                }
            }
            @Suppress("UNREACHABLE_CODE") null
        }

    private fun askTcp(server: InetAddress, network: Network?, query: ByteArray): ByteArray = Socket().use { socket ->
        network?.bindSocket(socket)
        protect(socket)
        socket.soTimeout = TCP_TIMEOUT_MS
        socket.connect(InetSocketAddress(server, 53), TCP_TIMEOUT_MS)
        DataOutputStream(socket.getOutputStream()).apply {
            writeShort(query.size)
            write(query)
            flush()
        }
        val input = DataInputStream(socket.getInputStream())
        ByteArray(input.readUnsignedShort()).also {
            input.readFully(it)
            check(DnsPacket.isAnswerTo(query, it, it.size)) { "Unexpected DNS answer" }
        }
    }

    /** Another VPN took over, or the user turned this one off in Android's settings. Android allows one VPN at a time. */
    override fun onRevoke() {
        DnsRecording.setEnabled(this, false)
        AgentLog.warn("DNS recording stopped: another VPN started, or it was turned off in Android's settings")
        stopNow()
    }

    override fun onDestroy() {
        if (instance === this) instance = null
        close()
        runCatching { connectivity.unregisterNetworkCallback(networkCallback) }
        pool.shutdown()
        scheduler.shutdown()
        super.onDestroy()
    }

    private fun stopNow() {
        close()
        stopSelf()
    }

    private fun close() {
        synchronized(stateLock) {
            reader?.interrupt()
            reader = null
            tcpEndpoint?.clear()
            tcpEndpoint = null
            runCatching { tun?.close() }
            tun = null
            output = null
            DnsRecording.runningNow.value = false
        }
        // Off the caller's thread, which may be the main one.
        submit { flush() }
    }

    companion object {
        /** Private addresses of this VPN. Only the DNS address is routed into it. */
        private const val VPN_ADDRESS = "10.215.173.1"
        private const val DNS_ADDRESS = "10.215.173.2"
        private const val DNS_IP = 0x0AD7AD02
        private val DNS_IP_BYTES = DnsPacket.address(DNS_IP)
        private const val MTU = 1_500
        private const val MAX_PACKET = 65_535
        private const val MAX_DNS = 4_096
        private const val UDP_TIMEOUT_MS = 4_000L
        private const val RESEND_MS = 1_000L
        private const val TCP_TIMEOUT_MS = 3_000
        private const val MAX_IN_FLIGHT = 64
        private const val TCP_TICK_MS = 250L
        private const val FLUSH_SECONDS = 10L
        private const val FLUSH_AT = 500

        @Volatile private var instance: DnsRecorderService? = null

        internal fun stop(context: Context) {
            // Android stays bound to a VPN service until its interface is closed, so stopService alone does nothing.
            instance?.stopNow()
            runCatching { context.stopService(Intent(context, DnsRecorderService::class.java)) }
        }
    }
}
