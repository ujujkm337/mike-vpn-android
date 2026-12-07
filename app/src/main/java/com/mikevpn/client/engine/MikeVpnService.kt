package com.mikevpn.client.engine

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.mikevpn.client.MainActivity
import com.mikevpn.client.R
import com.mikevpn.client.VariantDiagnostics
import com.mikevpn.client.loadInstalledLaunchablePackages
import com.mikevpn.client.adblock.HaGeZiBlocklistRepository
import com.mikevpn.client.autoconnect.FeedParser
import com.mikevpn.client.autoconnect.FoundNode
import com.mikevpn.client.autoconnect.NoServerFoundException
import com.mikevpn.client.autoconnect.NodeFinder
import com.mikevpn.client.autoconnect.VerifiedServerScanner
import com.mikevpn.client.autoconnect.VerifiedServerStore
import com.mikevpn.client.data.MikeVpnPreferences
import com.mikevpn.client.data.ProfileVault
import com.mikevpn.client.policy.AppRoutingMode
import com.mikevpn.client.profile.VlessProfile
import com.mikevpn.client.profile.VlessUriParser
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * Mike VPN's own Android VpnService.
 *
 * Consumer flow: single "connect" command picks the fastest locally verified VLESS server
 * (respecting optional strict Russian whitelist bypass mode), brings up the TUN interface,
 * confirms live traffic against an independent HTTPS endpoint, reacts promptly to Wi-Fi <-> LTE
 * transitions, pauses cleanly in WAITING_NETWORK when offline, and auto-recovers if a server dies.
 */
class MikeVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val tunnelLock = Mutex()
    private val commandLock = Any()
    private val commandGeneration = AtomicLong(0L)
    private var connectJob: Job? = null
    private var watchdogJob: Job? = null

    private val underlyingNetworks = ConcurrentHashMap.newKeySet<Long>()
    private val networkEvents = Channel<Unit>(Channel.CONFLATED)

    @Volatile
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var lastPrimaryNetHandle: Long = -1L

    @Volatile
    private var vpnInterface: ParcelFileDescriptor? = null

    @Volatile
    private var coreController: CoreController? = null

    private val preferences by lazy { MikeVpnPreferences(applicationContext) }
    private val profileVault by lazy { ProfileVault(applicationContext) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_AUTO_CONNECT -> {
                VerifiedServerScanner.stop()
                val wl = preferences.isWhitelistBypassEnabled()
                ensureForeground(if (wl) "Ищем RU/whitelist сервер…" else "Ищем быстрый сервер…")
                replaceConnectJob { gen -> runAutoConnect(gen, emptySet(), whitelistOnly = wl) }
            }
            ACTION_RECONNECT -> {
                VerifiedServerScanner.stop()
                val wl = preferences.isWhitelistBypassEnabled()
                val currentId = VpnRuntimeState.state.value.activeServerId
                val currentItem = currentId?.let(VerifiedServerStore::getItem)
                val currentNode = currentId?.let(VerifiedServerStore::getNode)
                ensureForeground("Применяем настройки…")
                // Keep the exact same server when only AdBlock changed and it fits the active mode.
                if (currentNode != null && (!wl || currentItem?.isRuWhitelist == true)) {
                    replaceConnectJob { gen -> runConnectVerified(gen, currentNode, whitelistOnly = wl) }
                } else {
                    replaceConnectJob { gen -> runAutoConnect(gen, emptySet(), whitelistOnly = wl) }
                }
            }
            ACTION_SWITCH_SERVER -> {
                VerifiedServerScanner.stop()
                val wl = preferences.isWhitelistBypassEnabled()
                ensureForeground("Переключаем на другой сервер…")
                val currentId = VpnRuntimeState.state.value.activeServerId
                val excluded = buildSet {
                    if (currentId != null) {
                        add(currentId)
                        VerifiedServerStore.getNode(currentId)?.let { add(FeedParser.identity(it.profile)) }
                    }
                }
                replaceConnectJob { gen ->
                    runAutoConnect(gen, excluded, allowAnyFresh = true, whitelistOnly = wl)
                }
            }
            ACTION_CONNECT_VERIFIED -> {
                VerifiedServerScanner.stop()
                val wl = preferences.isWhitelistBypassEnabled()
                val serverId = intent.getStringExtra(EXTRA_SERVER_ID)
                val node = serverId?.let(VerifiedServerStore::getNode)
                if (node == null) {
                    ensureForeground("Ищем быстрый сервер…")
                    replaceConnectJob { gen -> runAutoConnect(gen, emptySet(), whitelistOnly = wl) }
                } else {
                    ensureForeground("Подключаемся к выбранному серверу…")
                    replaceConnectJob { gen -> runConnectVerified(gen, node, whitelistOnly = wl) }
                }
            }
            ACTION_CONNECT, ACTION_RESTART -> {
                VerifiedServerScanner.stop()
                ensureForeground("Подключаемся…")
                val uri = intent.getStringExtra(EXTRA_PROFILE_URI) ?: profileVault.selectedUri()
                if (uri.isNullOrBlank()) {
                    val gen = commandGeneration.incrementAndGet()
                    failConnect(gen, "Сначала выберите VLESS-профиль")
                    return START_NOT_STICKY
                }
                replaceConnectJob { gen -> runManualConnect(gen, uri) }
            }
            ACTION_DISCONNECT -> disconnect()
            else -> {
                if (VpnRuntimeState.state.value.phase == VpnPhase.DISCONNECTED) {
                    stopSelf(startId)
                }
                return START_NOT_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        disconnect(message = "VPN-разрешение отозвано")
        super.onRevoke()
    }

    override fun onDestroy() {
        commandGeneration.incrementAndGet()
        unregisterNetworkMonitor()
        synchronized(commandLock) {
            watchdogJob?.cancel()
            watchdogJob = null
            connectJob?.cancel()
            connectJob = null
        }
        stopTunnel()
        scope.cancel()
        val current = VpnRuntimeState.state.value
        if (current.phase != VpnPhase.DISCONNECTED && current.phase != VpnPhase.ERROR) {
            VpnRuntimeState.publish(VpnUiState())
            MikeVpnTileService.requestUpdate(applicationContext)
        }
        super.onDestroy()
    }

    // region serialized lifecycle commands

    /** Atomically cancels any prior connect/watchdog job and starts [block] under a fresh generation. */
    private fun replaceConnectJob(block: suspend (generation: Long) -> Unit) {
        val gen: Long
        val previousConnect: Job?
        val previousWatchdog: Job?
        synchronized(commandLock) {
            gen = commandGeneration.incrementAndGet()
            previousConnect = connectJob
            previousWatchdog = watchdogJob
            watchdogJob = null
            previousWatchdog?.cancel()
            connectJob = scope.launch {
                previousConnect?.cancelAndJoin()
                if (gen != commandGeneration.get()) return@launch
                block(gen)
            }
        }
    }

    /** Replaces the active tunnel from the watchdog only if no newer user command superseded it. */
    private fun replaceFromWatchdog(expectedGen: Long, block: suspend (generation: Long) -> Unit) {
        synchronized(commandLock) {
            if (expectedGen != commandGeneration.get()) return
            val newGen = commandGeneration.incrementAndGet()
            watchdogJob = null
            connectJob = scope.launch {
                if (newGen != commandGeneration.get()) return@launch
                block(newGen)
            }
        }
    }

    private fun disconnect(message: String? = null) {
        val gen: Long
        val previousConnect: Job?
        val previousWatchdog: Job?
        synchronized(commandLock) {
            gen = commandGeneration.incrementAndGet()
            previousConnect = connectJob
            connectJob = null
            previousWatchdog = watchdogJob
            watchdogJob = null
            previousWatchdog?.cancel()
            previousConnect?.cancel()
        }
        unregisterNetworkMonitor()
        scope.launch {
            previousConnect?.join()
            previousWatchdog?.join()
            if (gen != commandGeneration.get()) return@launch
            stopTunnel()
            if (gen != commandGeneration.get()) return@launch
            VariantDiagnostics.disconnected()
            VpnRuntimeState.publish(VpnUiState(message = message))
            MikeVpnTileService.requestUpdate(applicationContext)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun isCurrent(gen: Long): Boolean = gen == commandGeneration.get()

    // endregion

    // region connect flows

    private suspend fun runAutoConnect(
        gen: Long,
        initiallyExcluded: Set<String>,
        allowAnyFresh: Boolean = false,
        whitelistOnly: Boolean = false,
    ) {
        if (!hasPhysicalNetwork()) {
            failConnect(gen, "Нет подключения к интернету. Включите Wi-Fi или мобильную сеть и попробуйте снова.")
            return
        }
        val excluded = initiallyExcluded.toMutableSet()
        val finder = NodeFinder(applicationContext)
        VariantDiagnostics.connecting()
        publishStep(
            gen,
            if (whitelistOnly) "Подготовка (обход белых списков)" else "Подготовка",
            reset = true,
            whitelistOnly = whitelistOnly,
        )
        var lastMessage: String? = null
        try {
            repeat(MAX_CONNECT_ATTEMPTS) {
                if (!isCurrent(gen)) return
                val maxCachedMs = if (allowAnyFresh) Long.MAX_VALUE else INSTANT_RECONNECT_MAX_MS
                val cached = VerifiedServerStore.fastestFresh(
                    excludedIdentities = excluded,
                    maxLatencyMs = maxCachedMs,
                    requireWhitelist = whitelistOnly,
                )
                val found = cached ?: finder.find(
                    excluded = excluded,
                    whitelistOnly = whitelistOnly,
                ) { progress ->
                    if (!isCurrent(gen)) return@find
                    VpnRuntimeState.publish(
                        VpnUiState(
                            phase = VpnPhase.CONNECTING,
                            activeWhitelistBypass = whitelistOnly,
                            step = progress.message,
                            reachableServers = progress.reachable,
                            probedServers = progress.probed,
                            totalServers = progress.total,
                            foundServers = progress.foundCount,
                        ),
                    )
                    updateNotification(progress.message, connected = false)
                }
                if (!isCurrent(gen)) return
                val profile = found.profile
                val serverId = VerifiedServerStore.idFor(profile)
                publishStep(
                    gen,
                    if (cached != null) "Подключаем быстрый проверенный сервер" else "Устанавливаем защищённое соединение",
                    whitelistOnly = whitelistOnly,
                )
                try {
                    val adBlockApplied = startTunnel(gen, profile, resolvedAddress = found.resolvedIp)
                    if (!isCurrent(gen)) return
                    delay(TUNNEL_SETTLE_DELAY_MS)
                    publishStep(gen, "Проверяем соединение", whitelistOnly = whitelistOnly)
                    val latency = verifyRunningTunnel(attempts = 3, preferredUrl = found.matchedUrl)
                        ?: throw IllegalStateException("Tunnel did not carry traffic")
                    if (!isCurrent(gen)) return
                    profileVault.rememberGoodUri(profile.originalUri)
                    VerifiedServerStore.upsert(found.copy(latencyMs = latency), isRuWhitelist = whitelistOnly)
                    publishConnected(gen, profile, latency, serverId, whitelistOnly, adBlockApplied)
                    registerNetworkMonitor()
                    startWatchdog(gen, profile, serverId, whitelistOnly, found.matchedUrl)
                    return
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (exception: Exception) {
                    if (!isCurrent(gen)) return
                    VariantDiagnostics.searchInfo("Туннель не прошёл живую проверку, пробуем следующий узел")
                    excluded += FeedParser.identity(profile)
                    excluded += serverId
                    VerifiedServerStore.markFailed(profile)
                    profileVault.forgetGoodUri(profile.originalUri)
                    stopTunnel()
                    if (!hasPhysicalNetwork()) {
                        enterWaitingForNetwork(gen, whitelistOnly)
                        return
                    }
                    lastMessage = safeError(exception)
                }
            }
            failConnect(gen, lastMessage ?: "Не удалось установить соединение. Попробуйте ещё раз.")
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (exception: NoServerFoundException) {
            if (!hasPhysicalNetwork()) {
                failConnect(gen, "Потеряно подключение к интернету. Проверьте Wi-Fi или мобильную сеть.")
            } else {
                failConnect(gen, exception.message ?: "Не найден рабочий сервер")
            }
        } catch (exception: Exception) {
            failConnect(gen, safeError(exception))
        }
    }

    private suspend fun runConnectVerified(gen: Long, node: FoundNode, whitelistOnly: Boolean) {
        if (!hasPhysicalNetwork()) {
            failConnect(gen, "Нет подключения к интернету. Включите Wi-Fi или мобильную сеть.")
            return
        }
        val profile = node.profile
        val serverId = VerifiedServerStore.idFor(profile)
        val effectiveWl = whitelistOnly || (VerifiedServerStore.getItem(serverId)?.isRuWhitelist == true)
        VariantDiagnostics.connecting()
        publishStep(gen, "Подключаемся к ${displayName(profile, serverId)}", reset = true, whitelistOnly = whitelistOnly)
        try {
            val adBlockApplied = startTunnel(gen, profile, resolvedAddress = node.resolvedIp)
            if (!isCurrent(gen)) return
            delay(TUNNEL_SETTLE_DELAY_MS)
            publishStep(gen, "Проверяем соединение", whitelistOnly = whitelistOnly)
            val latency = verifyRunningTunnel(attempts = 2, preferredUrl = node.matchedUrl)
                ?: throw IllegalStateException("Selected server did not carry traffic")
            if (!isCurrent(gen)) return
            profileVault.rememberGoodUri(profile.originalUri)
            VerifiedServerStore.upsert(node.copy(latencyMs = latency), isRuWhitelist = effectiveWl)
            publishConnected(gen, profile, latency, serverId, whitelistOnly, adBlockApplied)
            registerNetworkMonitor()
            startWatchdog(gen, profile, serverId, whitelistOnly, node.matchedUrl)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            if (!isCurrent(gen)) return
            VariantDiagnostics.searchInfo("Выбранный сервер перестал отвечать, удаляем из списка")
            VerifiedServerStore.markFailed(profile)
            profileVault.forgetGoodUri(profile.originalUri)
            stopTunnel()
            failConnect(gen, "Выбранный сервер перестал отвечать и убран из списка. Выберите другой или нажмите «Подключиться».")
        }
    }

    private suspend fun runManualConnect(gen: Long, uri: String) {
        VariantDiagnostics.connecting()
        publishStep(gen, "Подготовка защищённого туннеля", reset = true)
        try {
            val profile = VlessUriParser.parse(uri)
            val adBlockApplied = startTunnel(gen, profile)
            if (!isCurrent(gen)) return
            publishConnected(
                gen,
                profile,
                latency = null,
                serverId = VerifiedServerStore.idFor(profile),
                whitelistBypass = preferences.isWhitelistBypassEnabled(),
                adBlockEnabled = adBlockApplied,
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (exception: Exception) {
            stopTunnel()
            failConnect(gen, safeError(exception))
        }
    }

    /** Waits calmly while the device is offline (metro, airplane mode), then reconnects automatically. */
    private suspend fun enterWaitingForNetwork(gen: Long, whitelistOnly: Boolean) {
        if (!isCurrent(gen)) return
        stopTunnel()
        registerNetworkMonitor()
        VariantDiagnostics.searchInfo("Сеть недоступна — ожидаем восстановления интернета")
        VpnRuntimeState.publish(
            VpnUiState(
                phase = VpnPhase.WAITING_NETWORK,
                activeWhitelistBypass = whitelistOnly,
                step = "Подключимся автоматически при появлении сети",
            ),
        )
        MikeVpnTileService.requestUpdate(applicationContext)
        updateNotification("Нет сети · ждём восстановления…", connected = false)
        while (isCurrent(gen)) {
            if (hasPhysicalNetwork()) {
                delay(NETWORK_SETTLE_DELAY_MS)
                if (isCurrent(gen) && hasPhysicalNetwork()) {
                    runAutoConnect(gen, emptySet(), allowAnyFresh = true, whitelistOnly = preferences.isWhitelistBypassEnabled())
                    return
                }
            }
            withTimeoutOrNull(OFFLINE_POLL_MS) { networkEvents.receive() }
        }
    }

    private fun failConnect(gen: Long, message: String) {
        if (!isCurrent(gen)) return
        unregisterNetworkMonitor()
        VariantDiagnostics.failed(message)
        VpnRuntimeState.publish(VpnUiState(VpnPhase.ERROR, message = message))
        MikeVpnTileService.requestUpdate(applicationContext)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun publishStep(
        gen: Long,
        step: String,
        reset: Boolean = false,
        whitelistOnly: Boolean? = null,
    ) {
        if (!isCurrent(gen)) return
        val current = VpnRuntimeState.state.value
        VpnRuntimeState.publish(
            if (reset) {
                VpnUiState(VpnPhase.CONNECTING, activeWhitelistBypass = whitelistOnly, step = step)
            } else {
                current.copy(
                    phase = VpnPhase.CONNECTING,
                    activeWhitelistBypass = whitelistOnly ?: current.activeWhitelistBypass,
                    step = step,
                )
            },
        )
        if (reset) MikeVpnTileService.requestUpdate(applicationContext)
        updateNotification(step, connected = false)
    }

    private fun publishConnected(
        gen: Long,
        profile: VlessProfile,
        latency: Long?,
        serverId: String,
        whitelistBypass: Boolean,
        adBlockEnabled: Boolean,
    ) {
        if (!isCurrent(gen)) return
        val previous = VpnRuntimeState.state.value
        val label = displayName(profile, serverId)
        VariantDiagnostics.connected()
        VpnRuntimeState.publish(
            VpnUiState(
                phase = VpnPhase.CONNECTED,
                profileName = label,
                activeServerId = serverId,
                activeWhitelistBypass = whitelistBypass,
                activeAdBlock = adBlockEnabled,
                activeAppRoutingSignature = previous.activeAppRoutingSignature,
                message = previous.message.takeIf { previous.phase == VpnPhase.CONNECTED },
                blockedDomainCount = previous.blockedDomainCount,
                blocklistStale = previous.blocklistStale,
                blocklistUpdatedAtMillis = previous.blocklistUpdatedAtMillis,
                blocklistFromCache = previous.blocklistFromCache,
                connectedAtMillis = System.currentTimeMillis(),
                latencyMs = latency,
            ),
        )
        MikeVpnTileService.requestUpdate(applicationContext)
        updateNotification(connectedNotificationText(label, latency, whitelistBypass), connected = true)
    }

    private fun connectedNotificationText(label: String, latency: Long?, whitelistBypass: Boolean): String {
        val mode = if (whitelistBypass) " (обход БС)" else ""
        val ping = latency?.let { " · $it мс" }.orEmpty()
        return "$label$ping$mode"
    }

    // endregion

    // region network monitoring & watchdog

    private fun hasPhysicalNetwork(): Boolean {
        val cm = runCatching { getSystemService(ConnectivityManager::class.java) }.getOrNull() ?: return true
        val active = cm.activeNetwork
        if (active != null) {
            val caps = cm.getNetworkCapabilities(active)
            if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                return true
            }
        }
        return underlyingNetworks.isNotEmpty()
    }

    private fun registerNetworkMonitor() {
        if (networkCallback != null) return
        val cm = runCatching { getSystemService(ConnectivityManager::class.java) }.getOrNull() ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = network.networkHandle
                underlyingNetworks.add(handle)
                val previous = lastPrimaryNetHandle
                lastPrimaryNetHandle = handle
                if (previous != -1L && previous != handle) {
                    VariantDiagnostics.searchInfo("Сеть изменилась (Wi-Fi / мобильная), проверяем туннель")
                    networkEvents.trySend(Unit)
                } else if (VpnRuntimeState.state.value.phase == VpnPhase.WAITING_NETWORK) {
                    networkEvents.trySend(Unit)
                }
            }

            override fun onLost(network: Network) {
                underlyingNetworks.remove(network.networkHandle)
                if (underlyingNetworks.isEmpty()) {
                    networkEvents.trySend(Unit)
                }
            }
        }
        if (runCatching { cm.registerNetworkCallback(request, cb) }.isSuccess) {
            networkCallback = cb
        }
    }

    private fun unregisterNetworkMonitor() {
        val cb = networkCallback ?: return
        networkCallback = null
        lastPrimaryNetHandle = -1L
        underlyingNetworks.clear()
        runCatching { getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
    }

    /**
     * Re-checks traffic through the live tunnel periodically AND immediately on Wi-Fi <-> cellular
     * transitions. Pauses cleanly if the phone loses internet completely and resumes automatically.
     */
    private fun startWatchdog(
        gen: Long,
        profile: VlessProfile,
        serverId: String,
        whitelistOnly: Boolean,
        preferredUrl: String? = null,
    ) {
        synchronized(commandLock) {
            if (!isCurrent(gen)) return
            watchdogJob?.cancel()
            watchdogJob = scope.launch {
                var failures = 0
                // Drain any stale network transition signal before starting the loop.
                while (networkEvents.tryReceive().isSuccess) Unit
                val initialWake = withTimeoutOrNull(WATCHDOG_FIRST_DELAY_MS) { networkEvents.receive() }
                if (initialWake != null) delay(NETWORK_SETTLE_DELAY_MS)

                while (isActive && isCurrent(gen)) {
                    if (!hasPhysicalNetwork()) {
                        replaceFromWatchdog(gen) { newGen -> enterWaitingForNetwork(newGen, whitelistOnly) }
                        return@launch
                    }
                    val latency = verifyRunningTunnel(attempts = 1, preferredUrl = preferredUrl)
                    if (!isCurrent(gen)) return@launch
                    if (latency != null) {
                        failures = 0
                        VerifiedServerStore.updateLatency(serverId, latency)
                        val current = VpnRuntimeState.state.value
                        if (current.phase == VpnPhase.CONNECTED) {
                            VpnRuntimeState.publish(current.copy(latencyMs = latency))
                            updateNotification(
                                connectedNotificationText(current.profileName ?: displayName(profile, serverId), latency, whitelistOnly),
                                connected = true,
                            )
                        }
                        val wokeByNet = withTimeoutOrNull(WATCHDOG_INTERVAL_MS) { networkEvents.receive() }
                        if (wokeByNet != null) delay(NETWORK_SETTLE_DELAY_MS)
                    } else {
                        if (!hasPhysicalNetwork()) {
                            replaceFromWatchdog(gen) { newGen -> enterWaitingForNetwork(newGen, whitelistOnly) }
                            return@launch
                        }
                        failures++
                        if (failures >= WATCHDOG_MAX_FAILURES) {
                            VerifiedServerStore.markFailed(profile)
                            profileVault.forgetGoodUri(profile.originalUri)
                            val failed = setOf(FeedParser.identity(profile), serverId)
                            replaceFromWatchdog(gen) { newGen ->
                                publishStep(newGen, "Сервер перестал отвечать. Подбираем другой", reset = true, whitelistOnly = whitelistOnly)
                                runAutoConnect(
                                    gen = newGen,
                                    initiallyExcluded = failed,
                                    allowAnyFresh = true,
                                    whitelistOnly = preferences.isWhitelistBypassEnabled(),
                                )
                            }
                            return@launch
                        }
                        delay(WATCHDOG_RETRY_DELAY_MS)
                    }
                }
            }
        }
    }

    /**
     * Fetches a tiny HTTPS page through the running Xray instance; returns the delay or null.
     * Tries independent endpoints first when [preferredUrl] already succeeded during probing.
     */
    private suspend fun verifyRunningTunnel(attempts: Int, preferredUrl: String? = null): Long? {
        val controller = coreController ?: return null
        val urls = buildList {
            NodeFinder.PROBE_URLS.forEach { if (it != preferredUrl) add(it) }
            preferredUrl?.let(::add)
        }
        repeat(attempts) { index ->
            for (url in urls) {
                val delayMs = measureViaCore(controller, url)
                if (delayMs != null) return delayMs
            }
            if (index < attempts - 1) delay(900L)
        }
        return null
    }

    private suspend fun measureViaCore(controller: CoreController, url: String): Long? {
        val answer = CompletableDeferred<Long?>()
        Thread({
            answer.complete(runCatching { controller.measureDelay(url) }.getOrNull()?.takeIf { it >= 0 })
        }, "mikevpn-verify").apply { isDaemon = true }.start()
        return withTimeoutOrNull(VERIFY_TIMEOUT_MS) { answer.await() }
    }

    // endregion

    // region tunnel

    private suspend fun startTunnel(
        gen: Long,
        profile: VlessProfile,
        resolvedAddress: String? = null,
    ): Boolean = tunnelLock.withLock {
        stopTunnelLocked()
        var createdInterface: ParcelFileDescriptor? = null
        var createdController: CoreController? = null
        try {
            val adBlockEnabled = preferences.isAdBlockEnabled()
            val blocklist = if (adBlockEnabled) {
                HaGeZiBlocklistRepository(applicationContext).load(refreshIfDue = true)
            } else {
                HaGeZiBlocklistRepository.Snapshot(emptySet(), 0L, isStale = false)
            }
            if (adBlockEnabled) VariantDiagnostics.blocklistLoaded(blocklist.domains.size, blocklist.isStale, blocklist.fromCache)
            if (!isCurrent(gen)) throw CancellationException("Superseded before tunnel establish")

            val builder = Builder()
                .setSession("Mike VPN")
                .setMtu(XrayConfigBuilder.DEFAULT_MTU)
                .addAddress("10.111.222.1", 30)
                .addAddress("fd12:3456:789a::1", 126)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")
                .addDnsServer("2606:4700:4700::1111")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
            val routingSignature = applyAppRouting(builder)

            createdInterface = builder.establish()
                ?: throw IllegalStateException("Android did not establish the VPN interface")
            VariantDiagnostics.interfaceReady()

            CoreEnv.ensureInitialised(applicationContext)
            VariantDiagnostics.coreReady()
            createdController = Libv2ray.newCoreController(object : CoreCallbackHandler {
                override fun startup(): Long = 0L
                override fun shutdown(): Long = 0L
                override fun onEmitStatus(code: Long, message: String?): Long = 0L
            })
            val config = XrayConfigBuilder.build(
                profile = profile,
                routing = XrayRoutingSnapshot(
                    adBlockEnabled = adBlockEnabled,
                    adBlockDomains = blocklist.domains,
                    adAllowlist = preferences.adAllowlist(),
                    domainRules = preferences.domainRules(),
                ),
                resolvedAddress = resolvedAddress,
            )
            createdController.startLoop(config, createdInterface.fd)
            if (!createdController.isRunning) throw IllegalStateException("Xray did not start")

            vpnInterface = createdInterface
            coreController = createdController
            createdInterface = null
            createdController = null
            if (isCurrent(gen)) {
                VpnRuntimeState.publish(
                    VpnRuntimeState.state.value.copy(
                        activeAppRoutingSignature = routingSignature,
                        message = blocklist.error,
                        blockedDomainCount = blocklist.domains.size.takeIf { adBlockEnabled },
                        blocklistStale = if (adBlockEnabled) blocklist.isStale else null,
                        blocklistUpdatedAtMillis = blocklist.lastSuccessfulUpdateMillis.takeIf { it > 0L },
                        blocklistFromCache = if (adBlockEnabled) blocklist.fromCache else null,
                    ),
                )
            }
            adBlockEnabled
        } catch (exception: Exception) {
            runCatching { createdController?.stopLoop() }
            runCatching { createdInterface?.close() }
            throw exception
        }
    }

    private fun applyAppRouting(builder: Builder): Int {
        val signature = preferences.appRoutingConfigSignature()
        val installed = if (
            preferences.appRoutingMode() == AppRoutingMode.ALL_EXCEPT_SELECTED &&
            preferences.isAutoExcludeRussianApps()
        ) {
            loadInstalledLaunchablePackages(applicationContext)
        } else {
            emptySet()
        }
        val policy = preferences.effectiveAppRoutingPolicy(installed)
        when (policy.mode) {
            AppRoutingMode.ONLY_SELECTED -> {
                val packages = policy.selectedPackageNames - packageName
                require(packages.isNotEmpty()) { "В режиме «Только выбранные» выберите хотя бы одно приложение" }
                var added = 0
                packages.forEach { app ->
                    try {
                        builder.addAllowedApplication(app)
                        added++
                    } catch (_: PackageManager.NameNotFoundException) {
                        // An app can be uninstalled between the selection screen and connection.
                    }
                }
                require(added > 0) { "Выбранные приложения больше не установлены" }
            }
            AppRoutingMode.ALL_EXCEPT_SELECTED -> {
                // Exclude Mike VPN itself so Xray's own sockets use the underlying network.
                builder.addDisallowedApplication(packageName)
                (policy.selectedPackageNames - packageName).forEach { app ->
                    try {
                        builder.addDisallowedApplication(app)
                    } catch (_: PackageManager.NameNotFoundException) {
                        // Ignore removed apps; the remaining exclusions are still valid.
                    }
                }
            }
        }
        return signature
    }

    private fun stopTunnel() {
        stopTunnelLocked()
    }

    @Synchronized
    private fun stopTunnelLocked() {
        val controller = coreController
        coreController = null
        if (controller != null) runCatching { if (controller.isRunning) controller.stopLoop() }
        val descriptor = vpnInterface
        vpnInterface = null
        runCatching { descriptor?.close() }
    }

    // endregion

    private fun displayName(profile: VlessProfile, serverId: String? = null): String {
        if (serverId != null) {
            VerifiedServerStore.getItem(serverId)?.label?.let { return it }
        }
        return VerifiedServerStore.cleanDisplayName(profile)
    }

    private fun safeError(exception: Exception): String {
        if (exception is SecurityException) return "Не удалось получить разрешение VPN. Попробуйте подключиться ещё раз."
        if (exception is java.net.SocketTimeoutException) return "Истекло время ожидания сети."
        val safeMessage = exception.message.orEmpty()
        if (safeMessage == "В режиме «Только выбранные» выберите хотя бы одно приложение") return safeMessage
        if (safeMessage == "Выбранные приложения больше не установлены") return safeMessage
        if (safeMessage.startsWith("Only VLESS links")) return "Поддерживаются VLESS-ссылки."
        if (safeMessage.startsWith("Unsupported VLESS")) return "Профиль использует неподдерживаемый транспорт или защиту."
        if (safeMessage.startsWith("VLESS") || safeMessage.startsWith("Reality")) return "Проверьте формат VLESS-профиля."
        return "Не удалось запустить туннель. Проверьте подключение к интернету и попробуйте ещё раз."
    }

    // region notification

    private fun ensureForeground(message: String) {
        createNotificationChannel()
        ServiceCompat.startForeground(
            this,
            NOTIFICATION_ID,
            buildNotification(message, connected = false),
            if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED else 0,
        )
    }

    private fun updateNotification(message: String, connected: Boolean) {
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, buildNotification(message, connected))
        }
    }

    private fun buildNotification(text: String, connected: Boolean) = NotificationCompat.Builder(this, CHANNEL_ID)
        .setSmallIcon(R.drawable.ic_vpn_status)
        .setContentTitle(if (connected) "Mike VPN · Защищено" else "Mike VPN")
        .setContentText(text.take(96))
        .setOngoing(true)
        .setOnlyAlertOnce(true)
        .setCategory(NotificationCompat.CATEGORY_SERVICE)
        .setContentIntent(
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            ),
        )
        .apply {
            if (connected) {
                addAction(
                    0,
                    "Сменить",
                    PendingIntent.getService(
                        this@MikeVpnService,
                        2,
                        Intent(this@MikeVpnService, MikeVpnService::class.java).setAction(ACTION_SWITCH_SERVER),
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                    ),
                )
            }
        }
        .addAction(
            0,
            if (connected) "Отключить" else "Отмена",
            PendingIntent.getService(
                this,
                1,
                Intent(this, MikeVpnService::class.java).setAction(ACTION_DISCONNECT),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            ),
        )
        .build()

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            if (manager.getNotificationChannel(CHANNEL_ID) == null) {
                manager.createNotificationChannel(
                    NotificationChannel(CHANNEL_ID, "Mike VPN", NotificationManager.IMPORTANCE_LOW).apply {
                        description = "Состояние VPN-подключения"
                    },
                )
            }
        }
    }

    // endregion

    companion object {
        const val ACTION_AUTO_CONNECT = "com.mikevpn.client.action.AUTO_CONNECT"
        const val ACTION_RECONNECT = "com.mikevpn.client.action.RECONNECT"
        const val ACTION_SWITCH_SERVER = "com.mikevpn.client.action.SWITCH_SERVER"
        const val ACTION_CONNECT_VERIFIED = "com.mikevpn.client.action.CONNECT_VERIFIED"
        const val ACTION_CONNECT = "com.mikevpn.client.action.CONNECT"
        const val ACTION_RESTART = "com.mikevpn.client.action.RESTART"
        const val ACTION_DISCONNECT = "com.mikevpn.client.action.DISCONNECT"
        const val EXTRA_PROFILE_URI = "profile_uri"
        const val EXTRA_SERVER_ID = "server_id"

        private const val CHANNEL_ID = "mike_vpn_connection"
        private const val NOTIFICATION_ID = 31
        private const val MAX_CONNECT_ATTEMPTS = 5
        private const val TUNNEL_SETTLE_DELAY_MS = 350L
        private const val NETWORK_SETTLE_DELAY_MS = 1_500L
        private const val OFFLINE_POLL_MS = 4_000L
        private const val VERIFY_TIMEOUT_MS = 7_500L
        private const val INSTANT_RECONNECT_MAX_MS = 1_500L
        private const val WATCHDOG_FIRST_DELAY_MS = 20_000L
        private const val WATCHDOG_INTERVAL_MS = 30_000L
        private const val WATCHDOG_RETRY_DELAY_MS = 3_500L
        private const val WATCHDOG_MAX_FAILURES = 2
    }
}
