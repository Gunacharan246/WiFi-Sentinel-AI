package com.wifisentinel.ai.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.wifisentinel.ai.core.theme.RiskBadge
import com.wifisentinel.ai.core.theme.SecurityScoreRing
import com.wifisentinel.ai.core.theme.SentinelCard
import com.wifisentinel.ai.core.theme.SentinelErrorBanner
import com.wifisentinel.ai.ui.navigation.Screen
import com.wifisentinel.ai.wifi.DiscoveredNetwork
import com.wifisentinel.ai.wifi.ScanState
import com.wifisentinel.ai.wifi.SecurityProtocol
import com.wifisentinel.ai.wifi.WifiScannerManager

@Composable
fun DashboardScreen(
    discoveredNetworks: List<DiscoveredNetwork> = emptyList(),
    onNavigate: (Screen) -> Unit
) {
    val total = discoveredNetworks.size
    val secure = discoveredNetworks.count { it.protocol == SecurityProtocol.WPA3 || it.protocol == SecurityProtocol.WPA2 }
    val openCnt = discoveredNetworks.count { it.protocol == SecurityProtocol.OPEN }
    val highRisk = discoveredNetworks.count { it.riskHint == "High" || it.riskHint == "Critical" }
    val score = if (total == 0) 84 else ((secure * 95) / total - openCnt * 10).coerceIn(15, 98)

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(title = "Overall Security Posture", subtitle = "Latest network scan & AI advisory summary") {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                SecurityScoreRing(score = score, label = "POSTURE")
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    RiskBadge(if (score >= 80) "Low" else if (score >= 55) "Medium" else "High")
                    Text("Discovered: $total  |  Secure: $secure")
                    Text("Open: $openCnt  |  High Risk: $highRisk")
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
fun WifiDiscoveryScreen(
    networks: List<DiscoveredNetwork> = emptyList(),
    onScanResults: (List<DiscoveredNetwork>) -> Unit = {},
    onSelectNetwork: (DiscoveredNetwork) -> Unit = {},
    onNavigate: (Screen) -> Unit
) {
    val context = LocalContext.current
    var query by remember { mutableStateOf("") }
    var protocolFilter by remember { mutableStateOf<SecurityProtocol?>(null) }
    var sortDesc by remember { mutableStateOf(true) }
    var scanStatus by remember { mutableStateOf("Tap Scan to inspect nearby Wi-Fi networks.") }
    var scanState by remember { mutableStateOf(ScanState.IDLE) }

    val triggerScan = {
        val bundle = WifiScannerManager.scan(context)
        scanState = bundle.state
        scanStatus = bundle.statusMessage
        onScanResults(bundle.networks)
    }

    val permLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) { triggerScan() }

    val filtered = remember(networks, query, protocolFilter, sortDesc) {
        WifiScannerManager.filterAndSort(networks, query, protocolFilter, sortDesc)
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (scanState == ScanState.PERMISSION_REQUIRED || scanState == ScanState.LOCATION_DISABLED) {
            SentinelErrorBanner(
                title = "OS Permission / Location Required",
                detail = scanStatus,
                onRetry = { permLauncher.launch(WifiScannerManager.requiredPermissions()) }
            )
        }

        SentinelCard(
            title = "Wi-Fi Discovery",
            subtitle = scanStatus
        ) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text("Search SSID or BSSID") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                FilterChip(
                    selected = protocolFilter == null,
                    onClick = { protocolFilter = null },
                    label = { Text("All") }
                )
                listOf(
                    SecurityProtocol.WPA3,
                    SecurityProtocol.WPA2,
                    SecurityProtocol.WEP,
                    SecurityProtocol.OPEN
                ).forEach { proto ->
                    FilterChip(
                        selected = protocolFilter == proto,
                        onClick = { protocolFilter = proto },
                        label = { Text(proto.displayName) }
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        if (WifiScannerManager.hasScanPermission(context)) {
                            triggerScan()
                        } else {
                            permLauncher.launch(WifiScannerManager.requiredPermissions())
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Refresh Scan")
                }
                OutlinedButton(
                    onClick = { sortDesc = !sortDesc },
                    modifier = Modifier.weight(1f)
                ) {
                    Text(if (sortDesc) "Signal: High→Low" else "Signal: Low→High")
                }
            }
        }

        filtered.forEach { net ->
            SentinelCard(
                modifier = Modifier.clickable {
                    onSelectNetwork(net)
                    onNavigate(Screen.NetworkDetails)
                },
                title = net.ssid,
                subtitle = "${net.protocol.displayName} • ${net.rssiDbm} dBm • ${net.bandLabel} (Ch ${net.channel})"
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("BSSID: ${net.bssid} • ${net.status}", style = MaterialTheme.typography.bodyMedium)
                    RiskBadge(net.riskHint)
                }
            }
        }
    }
}

@Composable
fun NetworkDetailsScreen(
    selectedNetwork: DiscoveredNetwork? = null,
    onNavigate: (Screen) -> Unit
) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(
            title = "Observed Facts",
            subtitle = selectedNetwork?.ssid ?: "Select a network in Wi-Fi Discovery"
        ) {
            if (selectedNetwork == null) {
                Text("No network selected yet.")
            } else {
                Text("BSSID: ${selectedNetwork.bssid}")
                Text("Protocol: ${selectedNetwork.protocol.displayName} (${selectedNetwork.capabilitiesRaw})")
                Text("Signal: ${selectedNetwork.rssiDbm} dBm")
                Text("Frequency / Channel: ${selectedNetwork.frequencyMhz} MHz (${selectedNetwork.bandLabel}, Ch ${selectedNetwork.channel})")
                Text("Status: ${selectedNetwork.status}")
            }
        }
        SentinelCard(title = "Inferred Risks & Warnings", subtitle = "Derived from observable beacon settings") {
            RiskBadge(selectedNetwork?.riskHint ?: "Medium")
            val warnings = selectedNetwork?.securityWarnings.orEmpty()
            if (warnings.isEmpty()) {
                Text("No immediate legacy-protocol warnings observed.")
            } else {
                warnings.forEach { w -> Text("• $w") }
            }
        }
        SentinelCard(title = "Unknown Information", subtitle = "Properties not observable passively") {
            Text("Router firmware patch state, client isolation, upstream ISP path, evil-twin legitimacy.")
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
