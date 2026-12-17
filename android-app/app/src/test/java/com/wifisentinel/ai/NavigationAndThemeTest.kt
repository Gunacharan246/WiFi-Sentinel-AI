package com.wifisentinel.ai

import com.wifisentinel.ai.ui.navigation.Screen
import org.junit.Assert.assertEquals
import org.junit.Test

class NavigationAndThemeTest {
    @Test
    fun all16ScreensHaveUniqueRoutes() {
        val routes = Screen.entries.map { it.route }.toSet()
        assertEquals(16, Screen.entries.size)
        assertEquals(16, routes.size)
    }

    @Test
    fun routeLookupFallsBackToDashboard() {
        assertEquals(Screen.Dashboard, Screen.fromRoute("unknown_route"))
        assertEquals(Screen.PasswordVault, Screen.fromRoute("password_vault"))
    }
}
