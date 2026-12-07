package com.mikevpn.client.engine

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal enum class VpnPhase { DISCONNECTED, CONNECTING, CONNECTED, WAITING_NETWORK, ERROR }

internal data class VpnUiState(
    val phase: VpnPhase = VpnPhase.DISCONNECTED,
    val profileName: String? = null,
    /** Opaque non-sensitive digest matching VerifiedServerStore; never a URI, IP or UUID. */
    val activeServerId: String? = null,
    val message: String? = null,
    val blockedDomainCount: Int? = null,
    val blocklistStale: Boolean? = null,
    val blocklistUpdatedAtMillis: Long? = null,
    val blocklistFromCache: Boolean? = null,
    /** Settings actually active in the running tunnel (lets UI detect pending toggle changes). */
    val activeWhitelistBypass: Boolean? = null,
    val activeAdBlock: Boolean? = null,
    /** Short human-readable step while connecting ("Ищем быстрый сервер"). */
    val step: String? = null,
    val reachableServers: Int = 0,
    val probedServers: Int = 0,
    val totalServers: Int = 0,
    /** How many verified working servers have already been discovered during this connect attempt. */
    val foundServers: Int = 0,
    /** Wall-clock time the current tunnel was verified, for the connection timer. */
    val connectedAtMillis: Long? = null,
    /** Round-trip time of the last verified request through the tunnel. */
    val latencyMs: Long? = null,
)

/** In-process service status observable by the Compose activity. Contains no profile URI or UUID. */
internal object VpnRuntimeState {
    private val mutableState = MutableStateFlow(VpnUiState())
    val state = mutableState.asStateFlow()

    fun publish(value: VpnUiState) {
        mutableState.value = value
    }
}
