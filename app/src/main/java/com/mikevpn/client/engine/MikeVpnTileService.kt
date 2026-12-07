package com.mikevpn.client.engine

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.mikevpn.client.MainActivity
import com.mikevpn.client.R
import com.mikevpn.client.data.MikeVpnPreferences
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Android Quick Settings tile so users can toggle Mike VPN directly from the notification shade
 * next to Wi-Fi and Mobile Data.
 *
 * When VPN permission is already granted, toggles [MikeVpnService] straight in the background.
 * When permission has not been granted yet (or an OEM blocks background FGS start), collapses the
 * shade and launches [MainActivity] with [EXTRA_TILE_AUTO_CONNECT] to prompt once and connect.
 */
class MikeVpnTileService : TileService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var collectJob: Job? = null

    override fun onTileAdded() {
        super.onTileAdded()
        MikeVpnPreferences(applicationContext).setQsTileAdded(true)
        syncTile(VpnRuntimeState.state.value)
    }

    override fun onTileRemoved() {
        super.onTileRemoved()
        MikeVpnPreferences(applicationContext).setQsTileAdded(false)
    }

    override fun onStartListening() {
        super.onStartListening()
        MikeVpnPreferences(applicationContext).setQsTileAdded(true)
        syncTile(VpnRuntimeState.state.value)
        collectJob?.cancel()
        collectJob = scope.launch {
            VpnRuntimeState.state.collect { state -> syncTile(state) }
        }
    }

    override fun onStopListening() {
        collectJob?.cancel()
        collectJob = null
        super.onStopListening()
    }

    override fun onDestroy() {
        collectJob?.cancel()
        scope.cancel()
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        val currentPhase = VpnRuntimeState.state.value.phase
        when (currentPhase) {
            VpnPhase.CONNECTED, VpnPhase.CONNECTING, VpnPhase.WAITING_NETWORK -> {
                runCatching {
                    startService(Intent(this, MikeVpnService::class.java).setAction(MikeVpnService.ACTION_DISCONNECT))
                }
                syncTile(VpnUiState(phase = VpnPhase.DISCONNECTED))
            }
            VpnPhase.DISCONNECTED, VpnPhase.ERROR -> {
                val prepareIntent = runCatching { VpnService.prepare(this) }.getOrNull()
                if (prepareIntent == null) {
                    val started = runCatching {
                        ContextCompat.startForegroundService(
                            this,
                            Intent(this, MikeVpnService::class.java).setAction(MikeVpnService.ACTION_AUTO_CONNECT),
                        )
                    }.isSuccess
                    if (started) {
                        syncTile(VpnUiState(phase = VpnPhase.CONNECTING, step = "Подключаем…"))
                    } else {
                        unlockAndRun { openMainForAutoConnect() }
                    }
                } else {
                    unlockAndRun { openMainForAutoConnect() }
                }
            }
        }
    }

    private fun openMainForAutoConnect() {
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            .putExtra(EXTRA_TILE_AUTO_CONNECT, true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pendingIntent = PendingIntent.getActivity(
                this,
                TILE_ACTIVITY_REQUEST_CODE,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            runCatching { startActivityAndCollapse(pendingIntent) }
        } else {
            @Suppress("DEPRECATION")
            runCatching { startActivityAndCollapse(intent) }
        }
    }

    private fun syncTile(state: VpnUiState) {
        val tile = qsTile ?: return
        val wlSaved = runCatching { MikeVpnPreferences(applicationContext).isWhitelistBypassEnabled() }.getOrDefault(false)
        tile.label = getString(R.string.app_name)
        tile.icon = Icon.createWithResource(this, R.drawable.ic_vpn_status)

        val subtitle: String
        when (state.phase) {
            VpnPhase.CONNECTED -> {
                tile.state = Tile.STATE_ACTIVE
                val wl = state.activeWhitelistBypass == true
                subtitle = when {
                    wl && state.latencyMs != null -> "БС · ${state.latencyMs} мс"
                    wl -> "Обход БС"
                    state.latencyMs != null -> "Вкл · ${state.latencyMs} мс"
                    else -> "Защищено"
                }
            }
            VpnPhase.CONNECTING -> {
                tile.state = Tile.STATE_ACTIVE
                subtitle = "Подключаем…"
            }
            VpnPhase.WAITING_NETWORK -> {
                tile.state = Tile.STATE_ACTIVE
                subtitle = "Ждём сеть…"
            }
            VpnPhase.ERROR -> {
                tile.state = Tile.STATE_INACTIVE
                subtitle = "Ошибка"
            }
            VpnPhase.DISCONNECTED -> {
                tile.state = Tile.STATE_INACTIVE
                subtitle = if (wlSaved) "Выкл · БС" else "Выкл"
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = subtitle
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            tile.stateDescription = subtitle
        }
        tile.contentDescription = "Mike VPN: $subtitle"
        runCatching { tile.updateTile() }
    }

    companion object {
        const val EXTRA_TILE_AUTO_CONNECT = "com.mikevpn.client.extra.TILE_AUTO_CONNECT"
        private const val TILE_ACTIVITY_REQUEST_CODE = 32

        /** Asks Android to refresh the Quick Settings tile whenever VPN state changes. */
        fun requestUpdate(context: Context) {
            runCatching {
                requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, MikeVpnTileService::class.java),
                )
            }
        }
    }
}
