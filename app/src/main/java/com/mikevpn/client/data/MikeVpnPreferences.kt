package com.mikevpn.client.data

import android.content.Context
import com.google.gson.Gson
import com.google.gson.reflect.TypeToken
import com.mikevpn.client.policy.AppRoutingMode
import com.mikevpn.client.policy.AppRoutingPolicy
import com.mikevpn.client.policy.DomainPolicy
import com.mikevpn.client.policy.DomainRule
import com.mikevpn.client.policy.RussianAppBypassPresets

/** Non-secret user preferences. Imported VLESS credentials are stored separately in ProfileVault. */
class MikeVpnPreferences(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("mikevpn_preferences", Context.MODE_PRIVATE)
    private val gson = Gson()

    fun isAdBlockEnabled(): Boolean = prefs.getBoolean(KEY_AD_BLOCK, false)

    fun setAdBlockEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_AD_BLOCK, enabled).apply()
    }

    /** When enabled, auto-connect & server scan restrict strictly to RU/whitelist-capable relays. */
    fun isWhitelistBypassEnabled(): Boolean = prefs.getBoolean(KEY_WHITELIST_BYPASS, false)

    fun setWhitelistBypassEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_WHITELIST_BYPASS, enabled).apply()
    }

    fun appRoutingMode(): AppRoutingMode = runCatching {
        AppRoutingMode.valueOf(prefs.getString(KEY_APP_MODE, null) ?: AppRoutingMode.ALL_EXCEPT_SELECTED.name)
    }.getOrDefault(AppRoutingMode.ALL_EXCEPT_SELECTED)

    fun selectedPackages(): Set<String> = prefs.getStringSet(KEY_SELECTED_PACKAGES, emptySet())?.toSet().orEmpty()

    /** Automatically bypass popular Russian banks, marketplaces, gov portals & local services. */
    fun isAutoExcludeRussianApps(): Boolean = prefs.getBoolean(KEY_AUTO_EXCLUDE_RU_APPS, true)

    fun setAutoExcludeRussianApps(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_AUTO_EXCLUDE_RU_APPS, enabled).apply()
    }

    /** Russian preset packages the user explicitly chose to route THROUGH the VPN. */
    fun russianPresetOptOut(): Set<String> = prefs.getStringSet(KEY_RU_PRESET_OPT_OUT, emptySet())?.toSet().orEmpty()

    fun appRoutingPolicy(): AppRoutingPolicy = AppRoutingPolicy(appRoutingMode(), selectedPackages())

    /** Resolves the live policy including auto-excluded Russian apps among [installedPackages]. */
    fun effectiveAppRoutingPolicy(installedPackages: Collection<String>): AppRoutingPolicy {
        val mode = appRoutingMode()
        val effective = RussianAppBypassPresets.resolveEffectivePackages(
            mode = mode,
            manualSelected = selectedPackages(),
            autoExcludeRussianApps = isAutoExcludeRussianApps(),
            russianPresetOptOut = russianPresetOptOut(),
            installedPackages = installedPackages,
        )
        return AppRoutingPolicy(mode, effective)
    }

    /** Stable fingerprint of saved app-routing preferences for "reconnect to apply" indicator. */
    fun appRoutingConfigSignature(): Int {
        var hash = appRoutingMode().ordinal
        hash = 31 * hash + isAutoExcludeRussianApps().hashCode()
        hash = 31 * hash + selectedPackages().sorted().hashCode()
        hash = 31 * hash + russianPresetOptOut().sorted().hashCode()
        return hash
    }

    fun saveAppRouting(
        mode: AppRoutingMode,
        packageNames: Set<String>,
        autoExcludeRussianApps: Boolean = isAutoExcludeRussianApps(),
        russianPresetOptOut: Set<String> = russianPresetOptOut(),
    ) {
        prefs.edit()
            .putString(KEY_APP_MODE, mode.name)
            .putStringSet(KEY_SELECTED_PACKAGES, packageNames.toSet())
            .putBoolean(KEY_AUTO_EXCLUDE_RU_APPS, autoExcludeRussianApps)
            .putStringSet(KEY_RU_PRESET_OPT_OUT, russianPresetOptOut.toSet())
            .apply()
    }

    fun isQsTileAdded(): Boolean = prefs.getBoolean(KEY_QS_TILE_ADDED, false)

    fun setQsTileAdded(added: Boolean) {
        prefs.edit().putBoolean(KEY_QS_TILE_ADDED, added).apply()
    }

    fun adAllowlist(): Set<String> = prefs.getStringSet(KEY_AD_ALLOWLIST, emptySet())?.toSet().orEmpty()
        .mapNotNull { runCatching { DomainPolicy.normalizeDomain(it) }.getOrNull() }
        .toSet()

    fun saveAdAllowlist(domains: Set<String>) {
        val normalized = domains.mapNotNull { runCatching { DomainPolicy.normalizeDomain(it) }.getOrNull() }.toSet()
        prefs.edit().putStringSet(KEY_AD_ALLOWLIST, normalized).apply()
    }

    fun domainRules(): List<DomainRule> {
        val json = prefs.getString(KEY_DOMAIN_RULES, null) ?: return emptyList()
        val type = object : TypeToken<List<DomainRule>>() {}.type
        return runCatching {
            val entries: List<DomainRule> = gson.fromJson(json, type) ?: emptyList()
            entries.mapNotNull { rule ->
                runCatching { rule.copy(domain = DomainPolicy.normalizeDomain(rule.domain)) }.getOrNull()
            }.distinctBy { it.domain }
        }.getOrDefault(emptyList())
    }

    fun saveDomainRules(rules: List<DomainRule>) {
        val normalized = rules.map { it.copy(domain = DomainPolicy.normalizeDomain(it.domain)) }
            .distinctBy { it.domain }
        prefs.edit().putString(KEY_DOMAIN_RULES, gson.toJson(normalized)).apply()
    }

    fun enabledBlocklistId(): String = "hagezi-multi-normal"

    companion object {
        private const val KEY_AD_BLOCK = "ad_block_enabled"
        private const val KEY_WHITELIST_BYPASS = "whitelist_bypass_enabled"
        private const val KEY_APP_MODE = "app_routing_mode"
        private const val KEY_SELECTED_PACKAGES = "selected_packages"
        private const val KEY_AUTO_EXCLUDE_RU_APPS = "auto_exclude_ru_apps"
        private const val KEY_RU_PRESET_OPT_OUT = "ru_preset_opt_out"
        private const val KEY_QS_TILE_ADDED = "qs_tile_added"
        private const val KEY_AD_ALLOWLIST = "ad_allowlist"
        private const val KEY_DOMAIN_RULES = "domain_rules"
    }
}
