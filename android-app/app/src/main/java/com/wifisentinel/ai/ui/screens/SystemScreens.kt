package com.wifisentinel.ai.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.wifisentinel.ai.core.theme.SentinelCard
import com.wifisentinel.ai.ui.navigation.Screen

@Composable
fun ActivityHistoryScreen(onNavigate: (Screen) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(
            title = "Activity History",
            subtitle = "Audited security events, scans, and login attempts."
        ) {
            Text("Audit stream connects to FastAPI SecurityEvents in Phase 11.")
            OutlinedButton(onClick = { onNavigate(Screen.Dashboard) }, modifier = Modifier.fillMaxWidth()) {
                Text("Back to Dashboard")
            }
        }
    }
}

@Composable
fun UserProfileScreen(username: String, onNavigate: (Screen) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(title = "User Profile", subtitle = "Account & authorized device status") {
            Text("Signed in as: $username")
            Button(onClick = { onNavigate(Screen.Settings) }, modifier = Modifier.fillMaxWidth()) {
                Text("Application Settings")
            }
            OutlinedButton(onClick = { onNavigate(Screen.AboutProject) }, modifier = Modifier.fillMaxWidth()) {
                Text("About WiFi Sentinel AI")
            }
            Button(
                onClick = { onNavigate(Screen.Login) },
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Secure Logout")
            }
        }
    }
}

@Composable
fun SettingsScreen(
    darkTheme: Boolean,
    onToggleTheme: () -> Unit,
    onNavigate: (Screen) -> Unit
) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(title = "Appearance & Security Settings", subtitle = "Dark/Light Cyber-Obsidian theme and timeout rules") {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(if (darkTheme) "Dark Cyber-Obsidian Theme" else "Light Theme")
                Switch(checked = darkTheme, onCheckedChange = { onToggleTheme() })
            }
            OutlinedButton(onClick = { onNavigate(Screen.AboutProject) }, modifier = Modifier.fillMaxWidth()) {
                Text("About Project")
            }
        }
    }
}

@Composable
fun AboutProjectScreen(onNavigate: (Screen) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(
            title = "About WiFi Sentinel AI",
            subtitle = "Educational & Ethical Wi-Fi Cybersecurity Platform v1.0.0"
        ) {
            Text("Built with Kotlin, Jetpack Compose, Python PySide6, FastAPI, SQLAlchemy, and scikit-learn.")
            Button(onClick = { onNavigate(Screen.Dashboard) }, modifier = Modifier.fillMaxWidth()) {
                Text("Return to Dashboard")
            }
        }
    }
}
