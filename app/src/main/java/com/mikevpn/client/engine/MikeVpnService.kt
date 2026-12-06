package com.mikevpn.client.engine

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.mikevpn.client.MainActivity
import com.mikevpn.client.R
import com.mikevpn.client.VariantDiagnostics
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray

/**
 * Mike VPN's own Android VpnService.
 *
 * Normal (consumer) use is a single "connect" command: the service finds a working server on this
 * phone, brings the tunnel up, verifies traffic through the running tunnel and keeps watching it.
 * If the tunnel stops carrying traffic it silently looks for another working server.
 */
class MikeVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val tunnelLock = Mutex()
    private var connectJob: Job? = null
    private var watchdogJob: Job? = null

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
                ensureForeground("Ищем быстрый сервер…")
                replaceConnectJob { runAutoConnect(emptySet()) }
            }
            ACTION_SWITCH_SERVER -> {
                VerifiedServerScanner.stop()
                ensureForeground("Переключаем на другой сервер…")
                val currentId = VpnRuntimeState.state.value.activeServerId
                val excluded = buildSet {
                    if (currentId != null) {
                        add(currentId)
                        VerifiedServerStore.getNode(currentId)?.let { add(FeedParser.identity(it.profile)) }
                    }
                }
                replaceConnectJob { runAutoConnect(excluded, allowAnyFresh = true) }
            }
            ACTION_CONNECT_VERIFIED -> {
                VerifiedServerScanner.stop()
                val serverId = intent.getStringExtra(EXTRA_SERVER_ID)
                val node = serverId?.let(VerifiedServerStore::getNode)
                if (node == null) {
                    ensureForeground("Ищем быстрый сервер…")
                    replaceConnectJob { runAutoConnect(emptySet()) }
                } else {
                    ensureForeground("Подключаемся к выбранному серверу…")
                    replaceConnectJob { runConnectVerified(node) }
                }
            }
            ACTION_CONNECT, ACTION_RESTART -> {
                VerifiedServerScanner.stop()
                ensureForeground("Подключаемся…")
                val uri = intent.getStringExtra(EXTRA_PROFILE_URI) ?: profileVault.selectedUri()
                if (uri.isNullOrBlank()) {
                    VpnRuntimeState.publish(VpnUiState(VpnPhase.ERROR, message = "Сначала выберите VLESS-профиль"))
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                replaceConnectJob { runManualConnect(uri) }
            }
            ACTION_DISCONNECT -> disconnect()
            else -> {
                // Always-on/system restart is intentionally not enabled.
                stopSelf(startId)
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
        watchdogJob?.cancel()
        connectJob?.cancel()
        stopTunnel()
        scope.cancel()
        val current = VpnRuntimeState.state.value
        if (current.phase == VpnPhase.CONNECTED || current.phase == VpnPhase.CONNECTING) {
            VpnRuntimeState.publish(VpnUiState())
        }
        super.onDestroy()
    }

    // region commands

    /** Cancels whatever is running and starts [block] after it has fully stopped. */
    private fun replaceConnectJob(block: suspend () -> Unit) {
        val previous = connectJob
        val watchdog = watchdogJob
        watchdogJob = null
        watchdog?.cancel()
        connectJob = scope.launch {
            previous?.cancelAndJoin()
            block()
        }
    }

    private fun disconnect(message: String? = null) {
        val previous = connectJob
        connectJob = null
        val watchdog = watchdogJob
        watchdogJob = null
        watchdog?.cancel()
        previous?.cancel()
        scope.launch {
            previous?.join()
            watchdog?.join()
            stopTunnel()
            VariantDiagnostics.disconnected()
            VpnRuntimeState.publish(VpnUiState(message = message))
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    // endregion

    // region connect flows

    private suspend fun runAutoConnect(initiallyExcluded: Set<String>, allowAnyFresh: Boolean = false) {
        val excluded = initiallyExcluded.toMutableSet()
        val finder = NodeFinder(applicationContext)
        VariantDiagnostics.connecting()
        publishStep("Подготовка", reset = true)
        var lastMessage: String? = null
        try {
            repeat(MAX_CONNECT_ATTEMPTS) {
                val maxCachedMs = if (allowAnyFresh) Long.MAX_VALUE else INSTANT_RECONNECT_MAX_MS
                val cached = VerifiedServerStore.fastestFresh(excluded, maxLatencyMs = maxCachedMs)
                val found = cached ?: finder.find(excluded) { progress ->
                    VpnRuntimeState.publish(
                        VpnUiState(
                            phase = VpnPhase.CONNECTING,
                            step = progress.message,
                            reachableServers = progress.reachable,
                            probedServers = progress.probed,
                            totalServers = progress.total,
                            foundServers = progress.foundCount,
                        ),
                    )
                    updateNotification(progress.message)
                }
                val profile = found.profile
                val serverId = VerifiedServerStore.idFor(profile)
                if (cached != null) {
                    publishStep("Подключаем быстрый проверенный сервер")
                } else {
                    publishStep("Устанавливаем защищённое соединение")
                }
                try {
                    startTunnel(profile, resolvedAddress = found.resolvedIp)
                    delay(TUNNEL_SETTLE_DELAY_MS)
                    publishStep("Проверяем соединение")
                    val latency = verifyRunningTunnel(attempts = 3, preferredUrl = found.matchedUrl)
                        ?: throw IllegalStateException("Tunnel did not carry traffic")
                    profileVault.rememberGoodUri(profile.originalUri)
                    VerifiedServerStore.upsert(found.copy(latencyMs = latency))
                    publishConnected(profile, latency, serverId)
                    startWatchdog(profile, serverId, found.matchedUrl)
                    return
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (exception: Exception) {
                    VariantDiagnostics.searchInfo("Туннель не прошёл живую проверку, пробуем следующий узел")
                    excluded += FeedParser.identity(profile)
                    excluded += serverId
                    VerifiedServerStore.remove(serverId)
                    profileVault.forgetGoodUri(profile.originalUri)
                    stopTunnel()
                    lastMessage = safeError(exception)
                }
            }
            failConnect(lastMessage ?: "Не удалось установить соединение. Попробуйте ещё раз.")
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (exception: NoServerFoundException) {
            failConnect(exception.message ?: "Не найден рабочий сервер")
        } catch (exception: Exception) {
            failConnect(safeError(exception))
        }
    }

    private suspend fun runConnectVerified(node: FoundNode) {
        val profile = node.profile
        val serverId = VerifiedServerStore.idFor(profile)
        VariantDiagnostics.connecting()
        publishStep("Подключаемся к ${displayName(profile, serverId)}", reset = true)
        try {
            startTunnel(profile, resolvedAddress = node.resolvedIp)
            delay(TUNNEL_SETTLE_DELAY_MS)
            publishStep("Проверяем соединение")
            val latency = verifyRunningTunnel(attempts = 2, preferredUrl = node.matchedUrl)
                ?: throw IllegalStateException("Selected server did not carry traffic")
            profileVault.rememberGoodUri(profile.originalUri)
            VerifiedServerStore.upsert(node.copy(latencyMs = latency))
            publishConnected(profile, latency, serverId)
            startWatchdog(profile, serverId, node.matchedUrl)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            VariantDiagnostics.searchInfo("Выбранный сервер перестал отвечать, удаляем из списка")
            VerifiedServerStore.remove(serverId)
            profileVault.forgetGoodUri(profile.originalUri)
            stopTunnel()
            failConnect("Выбранный сервер перестал отвечать и убран из списка. Выберите другой или нажмите «Подключиться».")
        }
    }

    private suspend fun runManualConnect(uri: String) {
        VariantDiagnostics.connecting()
        publishStep("Подготовка защищённого туннеля", reset = true)
        try {
            val profile = VlessUriParser.parse(uri)
            startTunnel(profile)
            publishConnected(profile, latency = null, serverId = VerifiedServerStore.idFor(profile))
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (exception: Exception) {
            stopTunnel()
            failConnect(safeError(exception))
        }
    }

    private fun failConnect(message: String) {
        VariantDiagnostics.failed(message)
        VpnRuntimeState.publish(VpnUiState(VpnPhase.ERROR, message = message))
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun publishStep(step: String, reset: Boolean = false) {
        val current = VpnRuntimeState.state.value
        VpnRuntimeState.publish(
            if (reset) VpnUiState(VpnPhase.CONNECTING, step = step)
            else current.copy(phase = VpnPhase.CONNECTING, step = step),
        )
        updateNotification(step)
    }

    private fun publishConnected(profile: VlessProfile, latency: Long?, serverId: String) {
        val previous = VpnRuntimeState.state.value
        val label = displayName(profile, serverId)
        VariantDiagnostics.connected()
        VpnRuntimeState.publish(
            VpnUiState(
                phase = VpnPhase.CONNECTED,
                profileName = label,
                activeServerId = serverId,
                message = previous.message.takeIf { previous.phase == VpnPhase.CONNECTED },
                blockedDomainCount = previous.blockedDomainCount,
                blocklistStale = previous.blocklistStale,
                blocklistUpdatedAtMillis = previous.blocklistUpdatedAtMillis,
                blocklistFromCache = previous.blocklistFromCache,
                connectedAtMillis = System.currentTimeMillis(),
                latencyMs = latency,
            ),
        )
        updateNotification("Подключено · $label")
    }

    // endregion

    // region watchdog

    /** Re-checks traffic through the live tunnel and swaps to another server if it stops working. */
    private fun startWatchdog(profile: VlessProfile, serverId: String, preferredUrl: String? = null) {
        watchdogJob?.cancel()
        watchdogJob = scope.launch {
            var failures = 0
            delay(WATCHDOG_FIRST_DELAY_MS)
            while (isActive) {
                val latency = verifyRunningTunnel(attempts = 1, preferredUrl = preferredUrl)
                if (latency != null) {
                    failures = 0
                    VerifiedServerStore.updateLatency(serverId, latency)
                    val current = VpnRuntimeState.state.value
                    if (current.phase == VpnPhase.CONNECTED) VpnRuntimeState.publish(current.copy(latencyMs = latency))
                    delay(WATCHDOG_INTERVAL_MS)
                } else {
                    failures++
                    if (failures >= WATCHDOG_MAX_FAILURES) {
                        VerifiedServerStore.remove(serverId)
                        profileVault.forgetGoodUri(profile.originalUri)
                        val failed = setOf(FeedParser.identity(profile), serverId)
                        // Detach from this job before replacing it; the new flow owns the tunnel now.
                        watchdogJob = null
                        connectJob = scope.launch {
                            publishStep("Сервер перестал отвечать. Подбираем другой", reset = true)
                            runAutoConnect(failed, allowAnyFresh = true)
                        }
                        return@launch
                    }
                    delay(WATCHDOG_RETRY_DELAY_MS)
                }
            }
        }
    }

    /**
     * Fetches a tiny HTTPS page through the running Xray instance; returns the delay or null.
     * When [preferredUrl] already succeeded during candidate probing, tries an independent
     * endpoint first so the live tunnel is confirmed against two providers when possible.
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
            if (index < attempts - 1) delay(1_000)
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

    private suspend fun startTunnel(profile: VlessProfile, resolvedAddress: String? = null) = tunnelLock.withLock {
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

            val builder = Builder()
                .setSession("Mike VPN")
                .setMtu(XrayConfigBuilder.DEFAULT_MTU)
                .addAddress("10.111.222.1", 30)
                .addAddress("fd12:3456:789a::1", 126)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("1.1.1.1")
                .addDnsServer("2606:4700:4700::1111")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
            applyAppRouting(builder)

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
            VpnRuntimeState.publish(
                VpnRuntimeState.state.value.copy(
                    message = blocklist.error,
                    blockedDomainCount = blocklist.domains.size.takeIf { adBlockEnabled },
                    blocklistStale = if (adBlockEnabled) blocklist.isStale else null,
                    blocklistUpdatedAtMillis = blocklist.lastSuccessfulUpdateMillis.takeIf { it > 0L },
                    blocklistFromCache = if (adBlockEnabled) blocklist.fromCache else null,
                ),
            )
        } catch (exception: Exception) {
            runCatching { createdController?.stopLoop() }
            runCatching { createdInterface?.close() }
            throw exception
        }
    }

    private fun applyAppRouting(builder: Builder) {
        val policy = preferences.appRoutingPolicy()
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
    }

    private fun stopTunnel() {
        // Called from lifecycle callbacks too, so avoid suspending on the lock.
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
            buildNotification(message),
            if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED else 0,
        )
    }

    private fun updateNotification(message: String) {
        runCatching {
            getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, buildNotification(message))
        }
    }

    private fun buildNotification(text: String) = NotificationCompat.Builder(this, CHANNEL_ID)
        .setSmallIcon(R.drawable.ic_vpn_status)
        .setContentTitle("Mike VPN")
        .setContentText(text.take(80))
        .setOngoing(true)
        .setOnlyAlertOnce(true)
        .setCategory(NotificationCompat.CATEGORY_SERVICE)
        .setContentIntent(PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        ))
        .addAction(
            0,
            "Отключить",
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
        private const val VERIFY_TIMEOUT_MS = 7_500L
        private const val INSTANT_RECONNECT_MAX_MS = 1_500L
        private const val WATCHDOG_FIRST_DELAY_MS = 20_000L
        private const val WATCHDOG_INTERVAL_MS = 30_000L
        private const val WATCHDOG_RETRY_DELAY_MS = 4_000L
        private const val WATCHDOG_MAX_FAILURES = 3
    }
}
