package com.wifisentinel.ai.ui.navigation

import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.wifisentinel.ai.ui.screens.*
import com.wifisentinel.ai.wifi.DiscoveredNetwork

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SentinelNavGraph(
    darkTheme: Boolean,
    onToggleTheme: () -> Unit
) {
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentScreen = Screen.fromRoute(backStackEntry?.destination?.route)
    var currentUser by remember { mutableStateOf("Local Analyst") }
    var discoveredNetworks by remember { mutableStateOf<List<DiscoveredNetwork>>(emptyList()) }
    var selectedNetwork by remember { mutableStateOf<DiscoveredNetwork?>(null) }

    val navigateTo: (Screen) -> Unit = { target ->
        navController.navigate(target.route) {
            launchSingleTop = true
        }
    }

    val bottomTabs = listOf(
        Screen.Dashboard to Icons.Default.Dashboard,
        Screen.WifiDiscovery to Icons.Default.Wifi,
        Screen.PasswordVault to Icons.Default.Lock,
        Screen.EducationLab to Icons.Default.School,
        Screen.UserProfile to Icons.Default.Person
    )

    Scaffold(
        topBar = {
            if (currentScreen.showBottomBar) {
                TopAppBar(
                    title = { Text(currentScreen.title) },
                    actions = {
                        IconButton(onClick = onToggleTheme) {
                            Icon(
                                imageVector = if (darkTheme) Icons.Default.LightMode else Icons.Default.DarkMode,
                                contentDescription = "Toggle theme"
                            )
                        }
                        IconButton(onClick = { navigateTo(Screen.Settings) }) {
                            Icon(imageVector = Icons.Default.Settings, contentDescription = "Settings")
                        }
                    }
                )
            }
        },
        bottomBar = {
            if (currentScreen.showBottomBar) {
                NavigationBar {
                    bottomTabs.forEach { (screen, icon) ->
                        NavigationBarItem(
                            selected = currentScreen == screen,
                            onClick = { navigateTo(screen) },
                            icon = { Icon(icon, contentDescription = screen.title) },
                            label = { Text(screen.title.substringBefore(" ")) }
                        )
                    }
                }
            }
        }
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = Screen.Splash.route,
            modifier = Modifier.padding(innerPadding)
        ) {
            composable(Screen.Splash.route) { SplashScreen(navigateTo) }
            composable(Screen.Welcome.route) { WelcomeScreen(navigateTo) }
            composable(Screen.Login.route) {
                LoginScreen(navigateTo) { currentUser = it }
            }
            composable(Screen.BiometricAuth.route) {
                BiometricAuthScreen(navigateTo) { currentUser = it }
            }
            composable(Screen.Dashboard.route) { DashboardScreen(discoveredNetworks, navigateTo) }
            composable(Screen.WifiDiscovery.route) {
                WifiDiscoveryScreen(
                    networks = discoveredNetworks,
                    onScanResults = { discoveredNetworks = it },
                    onSelectNetwork = { selectedNetwork = it },
                    onNavigate = navigateTo
                )
            }
            composable(Screen.NetworkDetails.route) { NetworkDetailsScreen(selectedNetwork, navigateTo) }
            composable(Screen.AiAnalysis.route) { AiAnalysisScreen(navigateTo) }
            composable(Screen.ConnectionManager.route) {
                ConnectionManagerScreen(discoveredNetworks, navigateTo)
            }
            composable(Screen.PasswordVault.route) { PasswordVaultScreen(navigateTo) }
            composable(Screen.EducationLab.route) { EducationLabScreen(navigateTo) }
            composable(Screen.SecurityReports.route) {
                SecurityReportsScreen(discoveredNetworks, navigateTo)
            }
            composable(Screen.ActivityHistory.route) { ActivityHistoryScreen(navigateTo) }
            composable(Screen.UserProfile.route) { UserProfileScreen(currentUser, navigateTo) }
            composable(Screen.Settings.route) { SettingsScreen(darkTheme, onToggleTheme, navigateTo) }
            composable(Screen.AboutProject.route) { AboutProjectScreen(navigateTo) }
        }
    }
}
