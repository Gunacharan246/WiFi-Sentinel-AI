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
import androidx.fragment.app.FragmentActivity
import com.wifisentinel.ai.core.theme.RiskBadge
import com.wifisentinel.ai.core.theme.SentinelCard
import com.wifisentinel.ai.domain.EducationLabEngine
import com.wifisentinel.ai.domain.PdfReportGenerator
import com.wifisentinel.ai.security.BiometricAuthHelper
import com.wifisentinel.ai.security.EncryptedPasswordVault
import com.wifisentinel.ai.security.SecureClipboardHelper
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
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val vault = remember { EncryptedPasswordVault() }
    var unlocked by remember { mutableStateOf(vault.isUnlocked) }
    var search by remember { mutableStateOf("") }
    var newSsid by remember { mutableStateOf("") }
    var newPass by remember { mutableStateOf("") }
    var revealed by remember { mutableStateOf<String?>(null) }
    var status by remember { mutableStateOf("Vault locked. Re-authenticate via BiometricPrompt to reveal.") }

    val entries = remember(unlocked, search, status) { vault.listEntries(search) }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(
            title = "Encrypted Password Vault",
            subtitle = "AES-256-GCM protected by Android Keystore. Zero plaintext storage or transmission."
        ) {
            RiskBadge(if (unlocked) "Low" else "Medium")
            Text(status)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        if (activity != null) {
                            BiometricAuthHelper.promptBiometric(
                                activity = activity,
                                title = "Unlock Password Vault",
                                onSuccess = {
                                    vault.unlock()
                                    unlocked = true
                                    status = "Vault unlocked locally."
                                },
                                onFallbackRequested = { msg -> status = msg }
                            )
                        } else {
                            status = "BiometricPrompt requires FragmentActivity."
                        }
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Biometric Unlock")
                }
                OutlinedButton(
                    onClick = {
                        vault.lock()
                        unlocked = false
                        revealed = null
                        status = "Vault locked."
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Lock Vault")
                }
            }
        }

        SentinelCard(title = "Saved Credentials", subtitle = "Masked by default") {
            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                label = { Text("Search SSID") },
                modifier = Modifier.fillMaxWidth()
            )
            if (unlocked) {
                OutlinedTextField(value = newSsid, onValueChange = { newSsid = it }, label = { Text("New SSID") }, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(
                    value = newPass,
                    onValueChange = { newPass = it },
                    label = { Text("Passphrase") },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = {
                        runCatching { vault.addEntry(newSsid, "WPA2", newPass) }
                            .onSuccess {
                                newSsid = ""
                                newPass = ""
                                status = "Saved encrypted entry for ${it.ssid}."
                            }
                            .onFailure { status = it.message ?: "Error saving entry." }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Add Encrypted Credential")
                }
            }
            entries.forEach { entry ->
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text("${entry.ssid} (${entry.protocol})  ${entry.maskedPassword}")
                    Row {
                        TextButton(onClick = {
                            runCatching { vault.revealPassword(entry.entryId) }
                                .onSuccess {
                                    revealed = "${entry.ssid}: $it"
                                    SecureClipboardHelper.copySensitive(context, entry.ssid, it)
                                    status = "Copied with auto-clear."
                                }
                                .onFailure { status = it.message ?: "Unlock vault first." }
                        }) { Text("Reveal/Copy") }
                        TextButton(onClick = {
                            runCatching { vault.deleteEntry(entry.entryId) }
                                .onSuccess { status = "Deleted ${entry.ssid}." }
                                .onFailure { status = it.message ?: "Unlock vault first." }
                        }) { Text("Delete") }
                    }
                }
            }
            revealed?.let { Text(it) }
            OutlinedButton(onClick = { onNavigate(Screen.Dashboard) }, modifier = Modifier.fillMaxWidth()) {
                Text("Back to Dashboard")
            }
        }
    }
}

@Composable
fun EducationLabScreen(onNavigate: (Screen) -> Unit) {
    var selectedModuleIdx by remember { mutableStateOf(0) }
    var selectedLabIdx by remember { mutableStateOf(1) }
    var upgradeWpa3 by remember { mutableStateOf(false) }
    var disableWps by remember { mutableStateOf(false) }
    var enablePmf by remember { mutableStateOf(false) }
    var testPassword by remember { mutableStateOf("") }

    val mod = EducationLabEngine.modules[selectedModuleIdx]
    val labNet = EducationLabEngine.fictionalNetworks[selectedLabIdx]
    val (simScore, simRisk) = EducationLabEngine.simulateHardening(labNet, upgradeWpa3, disableWps, enablePmf)
    val pwReport = remember(testPassword) { EducationLabEngine.analyzePasswordStrengthLocal(testPassword) }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(title = "Modules A–H: ${mod.code}. ${mod.title}", subtitle = mod.summary) {
            Text("Takeaway: ${mod.takeaway}")
            Button(
                onClick = { selectedModuleIdx = (selectedModuleIdx + 1) % EducationLabEngine.modules.size },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Next Module (${mod.code} → ${EducationLabEngine.modules[(selectedModuleIdx + 1) % EducationLabEngine.modules.size].code})")
            }
        }

        SentinelCard(title = "Fictional Wi-Fi Lab: ${labNet.ssid}", subtitle = "${labNet.protocol} / ${labNet.cipher} • Base: ${labNet.baseScore}/100") {
            Text(labNet.scenarioBrief)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = upgradeWpa3, onCheckedChange = { upgradeWpa3 = it })
                Text("Upgrade to WPA3-SAE")
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = disableWps, onCheckedChange = { disableWps = it })
                Text("Disable WPS")
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = enablePmf, onCheckedChange = { enablePmf = it })
                Text("Enable PMF (802.11w)")
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                RiskBadge(simRisk)
                Text("Simulated Score: $simScore/100")
            }
            OutlinedButton(
                onClick = { selectedLabIdx = (selectedLabIdx + 1) % EducationLabEngine.fictionalNetworks.size },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Switch Fictional Lab Network")
            }
        }

        SentinelCard(title = "Local Password Strength Lab", subtitle = "Evaluated locally only — never transmitted") {
            OutlinedTextField(
                value = testPassword,
                onValueChange = { testPassword = it },
                label = { Text("Sample passphrase") },
                modifier = Modifier.fillMaxWidth()
            )
            Text("Rating: ${pwReport.rating} (${pwReport.score}/100) • Entropy: ${pwReport.entropyBits} bits")
            pwReport.improvements.forEach { tip -> Text("✓ $tip") }
            Button(onClick = { onNavigate(Screen.Dashboard) }, modifier = Modifier.fillMaxWidth()) {
                Text("Return to Dashboard")
            }
        }
    }
}

@Composable
fun SecurityReportsScreen(
    discoveredNetworks: List<DiscoveredNetwork> = emptyList(),
    onNavigate: (Screen) -> Unit
) {
    val context = LocalContext.current
    val report = remember(discoveredNetworks) { PdfReportGenerator.buildReport(discoveredNetworks) }
    var exportMessage by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        SentinelCard(
            title = "Security Reports (PDF)",
            subtitle = "Preview and export assessment summaries. Never contains passwords or credentials."
        ) {
            RiskBadge(report.riskClassification)
            Text(report.previewText, style = MaterialTheme.typography.bodyMedium)
            exportMessage?.let { Text(it) }
            Button(
                onClick = {
                    val file = PdfReportGenerator.exportPdf(context, report)
                    exportMessage = "Exported PDF to ${file.name}"
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Export PDF Report")
            }
            OutlinedButton(onClick = { onNavigate(Screen.ActivityHistory) }, modifier = Modifier.fillMaxWidth()) {
                Text("View Audit History")
            }
        }
    }
}
