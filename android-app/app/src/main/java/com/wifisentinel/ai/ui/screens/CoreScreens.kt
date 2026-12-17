package com.wifisentinel.ai.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.wifisentinel.ai.core.theme.RiskBadge
import com.wifisentinel.ai.core.theme.SecurityScoreRing
import com.wifisentinel.ai.core.theme.SentinelCard
import com.wifisentinel.ai.ui.navigation.Screen

@Composable
fun DashboardScreen(onNavigate: (Screen) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(title = "Overall Security Posture", subtitle = "Latest network scan & AI advisory summary") {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                SecurityScoreRing(score = 84, label = "POSTURE")
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    RiskBadge("Low")
                    Text("Discovered: 0  |  Secure: 0")
                    Text("Open: 0  |  High Risk: 0")
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { onNavigate(Screen.WifiDiscovery) }, modifier = Modifier.weight(1f)) {
                    Text("Scan Wi-Fi")
                }
                OutlinedButton(onClick = { onNavigate(Screen.SecurityReports) }, modifier = Modifier.weight(1f)) {
                    Text("PDF Reports")
                }
            }
        }

        SentinelCard(title = "Quick Modules", subtitle = "Navigate to security, vault, and learning tools") {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { onNavigate(Screen.AiAnalysis) }, modifier = Modifier.weight(1f)) {
                    Text("AI Analysis")
                }
                OutlinedButton(onClick = { onNavigate(Screen.PasswordVault) }, modifier = Modifier.weight(1f)) {
                    Text("Vault")
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { onNavigate(Screen.EducationLab) }, modifier = Modifier.weight(1f)) {
                    Text("Education Lab")
                }
                OutlinedButton(onClick = { onNavigate(Screen.ActivityHistory) }, modifier = Modifier.weight(1f)) {
                    Text("Activity")
                }
            }
        }
    }
}

@Composable
fun WifiDiscoveryScreen(onNavigate: (Screen) -> Unit) {
    var query by remember { mutableStateOf("") }
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(
            title = "Wi-Fi Discovery",
            subtitle = "Respects Android permissions, location gates, and OS scan throttling."
        ) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text("Search SSID") },
                modifier = Modifier.fillMaxWidth()
            )
            Button(onClick = { onNavigate(Screen.NetworkDetails) }, modifier = Modifier.fillMaxWidth()) {
                Text("Inspect Network Details")
            }
            OutlinedButton(onClick = { onNavigate(Screen.ConnectionManager) }, modifier = Modifier.fillMaxWidth()) {
                Text("Open Connection Manager")
            }
        }
    }
}

@Composable
fun NetworkDetailsScreen(onNavigate: (Screen) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(title = "Observed Facts", subtitle = "SSID, permitted BSSID, RSSI, frequency, channel, protocol") {
            Text("Directly observed OS telemetry appears here after scanning.")
        }
        SentinelCard(title = "Inferred Risks", subtitle = "Configuration weaknesses & protocol assessment") {
            RiskBadge("Medium")
        }
        SentinelCard(title = "Unknown Information", subtitle = "Properties not observable passively") {
            Text("Firmware version, client isolation, upstream ISP path.")
            Button(onClick = { onNavigate(Screen.AiAnalysis) }, modifier = Modifier.fillMaxWidth()) {
                Text("Run AI Security Analysis")
            }
        }
    }
}

@Composable
fun AiAnalysisScreen(onNavigate: (Screen) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(
            title = "AI Security Analysis",
            subtitle = "Synthetic-trained risk classifier & anomaly detector (advisory only)."
        ) {
            SecurityScoreRing(score = 78, label = "AI SCORE")
            Button(onClick = { onNavigate(Screen.SecurityReports) }, modifier = Modifier.fillMaxWidth()) {
                Text("Export PDF Report")
            }
        }
    }
}
