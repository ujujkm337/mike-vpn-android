package com.mikevpn.client.policy

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class AppRoutingPolicyTest {
    @Test
    fun `only selected mode sends selected packages to VPN`() {
        val policy = AppRoutingPolicy(AppRoutingMode.ONLY_SELECTED, setOf("org.example.browser"))
        assertTrue(policy.includesInVpn("org.example.browser"))
        assertFalse(policy.includesInVpn("org.example.mail"))
    }

    @Test
    fun `all except selected mode excludes selected packages from VPN`() {
        val policy = AppRoutingPolicy(AppRoutingMode.ALL_EXCEPT_SELECTED, setOf("org.example.mail"))
        assertFalse(policy.includesInVpn("org.example.mail"))
        assertTrue(policy.includesInVpn("org.example.browser"))
    }

    @Test
    fun `recognizes popular Russian banks, gov portals, marketplaces and services`() {
        assertEquals(RussianAppCategory.BANK, RussianAppBypassPresets.categoryOf("ru.sberbankmobile"))
        assertEquals(RussianAppCategory.BANK, RussianAppBypassPresets.categoryOf("com.idamob.tinkoff.android"))
        assertEquals(RussianAppCategory.BANK, RussianAppBypassPresets.categoryOf("ru.vtb24.mobilebanking.android"))
        assertEquals(RussianAppCategory.BANK, RussianAppBypassPresets.categoryOf("ru.alfabank.mobile.android"))
        assertEquals(RussianAppCategory.BANK, RussianAppBypassPresets.categoryOf("ru.nspk.sbpay"))
        assertEquals(RussianAppCategory.BANK, RussianAppBypassPresets.categoryOf("ru.nspk.mirpay"))
        assertEquals(RussianAppCategory.BANK, RussianAppBypassPresets.categoryOf("ru.sberbank.newcompanion"))

        assertEquals(RussianAppCategory.GOV, RussianAppBypassPresets.categoryOf("ru.rostel"))
        assertEquals(RussianAppCategory.GOV, RussianAppBypassPresets.categoryOf("ru.gosuslugi.auto"))
        assertEquals(RussianAppCategory.GOV, RussianAppBypassPresets.categoryOf("ru.gosuslugi.futureapp"))
        assertEquals(RussianAppCategory.GOV, RussianAppBypassPresets.categoryOf("ru.fns.lkfl"))
        assertEquals(RussianAppCategory.GOV, RussianAppBypassPresets.categoryOf("com.octopod.russianpost.client.android"))
        assertEquals(RussianAppCategory.GOV, RussianAppBypassPresets.categoryOf("ru.vk.store"))

        assertEquals(RussianAppCategory.MARKET, RussianAppBypassPresets.categoryOf("com.wildberries.ru"))
        assertEquals(RussianAppCategory.MARKET, RussianAppBypassPresets.categoryOf("ru.ozon.app.android"))
        assertEquals(RussianAppCategory.MARKET, RussianAppBypassPresets.categoryOf("com.avito.android"))
        assertEquals(RussianAppCategory.MARKET, RussianAppBypassPresets.categoryOf("ru.beru.android"))

        assertEquals(RussianAppCategory.SERVICE, RussianAppBypassPresets.categoryOf("ru.yandex.taxi"))
        assertEquals(RussianAppCategory.SERVICE, RussianAppBypassPresets.categoryOf("ru.mts.mymts"))
        assertEquals(RussianAppCategory.SERVICE, RussianAppBypassPresets.categoryOf("com.vkontakte.android"))
    }

    @Test
    fun `never auto-excludes web browsers or global messengers`() {
        assertNull(RussianAppBypassPresets.categoryOf("com.yandex.browser"))
        assertNull(RussianAppBypassPresets.categoryOf("com.yandex.searchapp"))
        assertNull(RussianAppBypassPresets.categoryOf("com.android.chrome"))
        assertNull(RussianAppBypassPresets.categoryOf("org.telegram.messenger"))
        assertNull(RussianAppBypassPresets.categoryOf("com.whatsapp"))
        assertNull(RussianAppBypassPresets.categoryOf("com.discord"))
        assertNull(RussianAppBypassPresets.categoryOf("com.google.android.youtube"))
    }

    @Test
    fun `resolveEffectivePackages merges installed Russian presets, respects opt-out and ignores in ONLY_SELECTED`() {
        val installed = listOf(
            "ru.sberbankmobile",
            "ru.rostel",
            "ru.ozon.app.android",
            "org.telegram.messenger",
            "com.example.custom",
            "com.android.chrome",
        )
        val effective = RussianAppBypassPresets.resolveEffectivePackages(
            mode = AppRoutingMode.ALL_EXCEPT_SELECTED,
            manualSelected = setOf("com.example.custom"),
            autoExcludeRussianApps = true,
            russianPresetOptOut = setOf("ru.ozon.app.android"),
            installedPackages = installed,
        )
        assertEquals(
            setOf("ru.sberbankmobile", "ru.rostel", "com.example.custom"),
            effective,
        )

        // When a user later installs a new Russian bank, it is auto-excluded without extra taps.
        val withNewBank = RussianAppBypassPresets.resolveEffectivePackages(
            mode = AppRoutingMode.ALL_EXCEPT_SELECTED,
            manualSelected = setOf("com.example.custom"),
            autoExcludeRussianApps = true,
            russianPresetOptOut = setOf("ru.ozon.app.android"),
            installedPackages = installed + "ru.alfabank.mobile.android",
        )
        assertTrue("ru.alfabank.mobile.android" in withNewBank)

        // Turning off auto-exclude keeps only manual exclusions.
        val manualOnly = RussianAppBypassPresets.resolveEffectivePackages(
            mode = AppRoutingMode.ALL_EXCEPT_SELECTED,
            manualSelected = setOf("com.example.custom"),
            autoExcludeRussianApps = false,
            russianPresetOptOut = emptySet(),
            installedPackages = installed,
        )
        assertEquals(setOf("com.example.custom"), manualOnly)

        // ONLY_SELECTED never mixes Russian bypass presets into the VPN allow-list.
        val onlyVpn = RussianAppBypassPresets.resolveEffectivePackages(
            mode = AppRoutingMode.ONLY_SELECTED,
            manualSelected = setOf("com.google.android.youtube"),
            autoExcludeRussianApps = true,
            russianPresetOptOut = emptySet(),
            installedPackages = installed,
        )
        assertEquals(setOf("com.google.android.youtube"), onlyVpn)
    }
}
