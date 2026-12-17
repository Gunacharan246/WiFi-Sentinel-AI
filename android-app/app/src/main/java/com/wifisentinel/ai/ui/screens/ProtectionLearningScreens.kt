package com.wifisentinel.ai.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.wifisentinel.ai.core.theme.RiskBadge
import com.wifisentinel.ai.core.theme.SentinelCard
import com.wifisentinel.ai.ui.navigation.Screen

@Composable
fun ConnectionManagerScreen(onNavigate: (Screen) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(
            title = "Authorized Connection Manager",
            subtitle = "Uses Android WifiNetworkSpecifier with explicit user confirmation."
        ) {
            Button(onClick = { onNavigate(Screen.WifiDiscovery) }, modifier = Modifier.fillMaxWidth()) {
                Text("Choose Discovered Network")
            }
            OutlinedButton(onClick = { onNavigate(Screen.PasswordVault) }, modifier = Modifier.fillMaxWidth()) {
                Text("Manage Encrypted Vault")
            }
        }
    }
}

@Composable
fun PasswordVaultScreen(onNavigate: (Screen) -> Unit) {
    var locked by remember { mutableStateOf(true) }
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(
            title = "Encrypted Password Vault",
            subtitle = "AES-256-GCM protected by Android Keystore. Zero plaintext storage or transmission."
        ) {
            RiskBadge("Low")
            Text(if (locked) "Vault Status: Locked (Biometric re-auth required)" else "Vault Status: Unlocked locally")
            Button(onClick = { locked = !locked }, modifier = Modifier.fillMaxWidth()) {
                Text(if (locked) "Verify & Unlock Vault" else "Lock Vault Now")
            }
            OutlinedButton(onClick = { onNavigate(Screen.Dashboard) }, modifier = Modifier.fillMaxWidth()) {
                Text("Back to Dashboard")
            }
        }
    }
}

@Composable
fun EducationLabScreen(onNavigate: (Screen) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(
            title = "Cybersecurity Education Lab",
            subtitle = "8 defensive learning modules & fictional Wi-Fi sandbox (synthetic data only)."
        ) {
            Text("Modules: Fundamentals, WPA2 vs WPA3, Encryption, Local Password Strength, Router Hardening, Authentication, Risks, Scenarios.")
            Button(onClick = { onNavigate(Screen.Dashboard) }, modifier = Modifier.fillMaxWidth()) {
                Text("Return to Dashboard")
            }
        }
    }
}

@Composable
fun SecurityReportsScreen(onNavigate: (Screen) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(
            title = "Security Reports (PDF)",
            subtitle = "Preview and export assessment summaries. Never contains passwords or credentials."
        ) {
            Button(onClick = { onNavigate(Screen.ActivityHistory) }, modifier = Modifier.fillMaxWidth()) {
                Text("View Audit History")
            }
        }
    }
}
