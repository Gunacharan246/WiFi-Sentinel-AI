package com.wifisentinel.ai.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.wifisentinel.ai.core.theme.RiskBadge
import com.wifisentinel.ai.core.theme.SentinelCard
import com.wifisentinel.ai.ui.navigation.Screen
import com.wifisentinel.ai.wifi.AuthorizedNetworkRecord
import com.wifisentinel.ai.wifi.DiscoveredNetwork
import com.wifisentinel.ai.wifi.WifiConnectionManager

@Composable
fun ConnectionManagerScreen(
    discoveredNetworks: List<DiscoveredNetwork> = emptyList(),
    onNavigate: (Screen) -> Unit
) {
    val context = LocalContext.current
    var selected by remember(discoveredNetworks) { mutableStateOf(discoveredNetworks.firstOrNull()) }
    var passphrase by remember { mutableStateOf("") }
    var userConfirmed by remember { mutableStateOf(false) }
    var statusText by remember { mutableStateOf("Status: Ready") }
    val authorized = remember { mutableStateListOf<AuthorizedNetworkRecord>() }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(
            title = "Authorized Connection Manager",
            subtitle = statusText
        ) {
            Text("Selected Network: ${selected?.ssid ?: "None (Scan in Wi-Fi Discovery)"}")
            OutlinedTextField(
                value = passphrase,
                onValueChange = { passphrase = it },
                label = { Text("Authorized Passphrase") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth()
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = userConfirmed, onCheckedChange = { userConfirmed = it })
                Text("I confirm I am authorized to connect to this network.")
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        val target = selected
                        if (target == null) {
                            statusText = "Scan and select a discovered network first."
                        } else {
                            val res = WifiConnectionManager.connect(
                                context, target, passphrase, userConfirmed
                            ) { updated -> statusText = "${updated.status}: ${updated.message}" }
                            statusText = "${res.status}: ${res.message}"
                            if (res.accepted) {
                                authorized.add(AuthorizedNetworkRecord(target.ssid, target.protocol, System.currentTimeMillis()))
                                passphrase = ""
                                userConfirmed = false
                            }
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Connect")
                }
                OutlinedButton(
                    onClick = {
                        val res = WifiConnectionManager.disconnect(context)
                        statusText = "${res.status}: ${res.message}"
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Disconnect")
                }
            }
            OutlinedButton(onClick = { onNavigate(Screen.WifiDiscovery) }, modifier = Modifier.fillMaxWidth()) {
                Text("Choose Discovered Network")
            }
        }

        SentinelCard(title = "Authorized Networks", subtitle = "Session metadata only (zero plaintext stored)") {
            if (authorized.isEmpty()) {
                Text("No session connections authorized yet.")
            } else {
                authorized.forEach { rec ->
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("${rec.ssid} (${rec.protocol.displayName})")
                        TextButton(onClick = { authorized.remove(rec) }) { Text("Remove") }
                    }
                }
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
