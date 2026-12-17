package com.wifisentinel.ai.ui.navigation

enum class Screen(
    val route: String,
    val title: String,
    val showBottomBar: Boolean = true
) {
    Splash("splash", "Splash", showBottomBar = false),
    Welcome("welcome", "Welcome", showBottomBar = false),
    Login("login", "Secure Login", showBottomBar = false),
    BiometricAuth("biometric_auth", "Biometric Auth", showBottomBar = false),
    Dashboard("dashboard", "Dashboard"),
    WifiDiscovery("wifi_discovery", "Wi-Fi Discovery"),
    NetworkDetails("network_details", "Network Details"),
    AiAnalysis("ai_analysis", "AI Security Analysis"),
    ConnectionManager("connection_manager", "Connection Manager"),
    PasswordVault("password_vault", "Password Vault"),
    EducationLab("education_lab", "Education Lab"),
    SecurityReports("security_reports", "Security Reports"),
    ActivityHistory("activity_history", "Activity History"),
    UserProfile("user_profile", "User Profile"),
    Settings("settings", "Settings"),
    AboutProject("about_project", "About Project");

    companion object {
        fun fromRoute(route: String?): Screen =
            entries.firstOrNull { it.route == route } ?: Dashboard
    }
}
