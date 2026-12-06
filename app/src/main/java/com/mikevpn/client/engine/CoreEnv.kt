package com.mikevpn.client.engine

import android.content.Context
import go.Seq
import libv2ray.Libv2ray
import java.io.File
import java.util.UUID

/** One-time initialisation of the embedded Xray core (geodata + environment). */
internal object CoreEnv {
    private val lock = Any()

    @Volatile
    private var initialised = false

    fun ensureInitialised(context: Context) {
        if (initialised) return
        synchronized(lock) {
            if (initialised) return
            val app = context.applicationContext
            val directory = File(app.filesDir, "xray-assets").apply { mkdirs() }
            listOf("geoip.dat", "geosite.dat").forEach { name ->
                val target = File(directory, name)
                if (!target.isFile || target.length() == 0L) {
                    val temporary = File(directory, "$name.tmp")
                    app.assets.open(name).use { input ->
                        temporary.outputStream().buffered().use { output -> input.copyTo(output) }
                    }
                    if (target.exists()) target.delete()
                    check(temporary.renameTo(target)) { "Xray data asset could not be installed" }
                }
            }
            Seq.setContext(app)
            Libv2ray.initCoreEnv(directory.absolutePath, installId(app))
            initialised = true
        }
    }

    private fun installId(context: Context): String {
        val prefs = context.getSharedPreferences("mikevpn_core", Context.MODE_PRIVATE)
        prefs.getString("xray_install_id", null)?.let { return it }
        val generated = UUID.randomUUID().toString()
        prefs.edit().putString("xray_install_id", generated).apply()
        return generated
    }
}
