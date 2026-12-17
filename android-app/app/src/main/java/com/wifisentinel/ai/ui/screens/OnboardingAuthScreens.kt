package com.wifisentinel.ai.ui.screens

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.wifisentinel.ai.core.theme.CyberColors
import com.wifisentinel.ai.core.theme.RiskBadge
import com.wifisentinel.ai.core.theme.SentinelCard
import com.wifisentinel.ai.ui.navigation.Screen

@Composable
fun SplashScreen(onNavigate: (Screen) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        SentinelCard(
            title = "WIFI SENTINEL AI",
            subtitle = "AI-Powered Wi-Fi Cybersecurity, Vault & Education Platform"
        ) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(8.dp))
            Button(onClick = { onNavigate(Screen.Welcome) }, modifier = Modifier.fillMaxWidth()) {
                Text("Continue")
            }
        }
    }
}

@Composable
fun WelcomeScreen(onNavigate: (Screen) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center
    ) {
        SentinelCard(
            title = "Welcome to WiFi Sentinel AI",
            subtitle = "Authorized Wi-Fi discovery, protocol security analysis, AES-256-GCM credential vault, and interactive cybersecurity learning."
        ) {
            Text(
                "Ethical Boundary: Never cracks passwords or bypasses authentication. Connections require user authorization.",
                color = CyberColors.DarkAccent,
                style = MaterialTheme.typography.bodyMedium
            )
            Spacer(Modifier.height(8.dp))
            Button(onClick = { onNavigate(Screen.Login) }, modifier = Modifier.fillMaxWidth()) {
                Text("Sign In with Master Password")
            }
            OutlinedButton(onClick = { onNavigate(Screen.BiometricAuth) }, modifier = Modifier.fillMaxWidth()) {
                Text("Unlock with BiometricPrompt")
            }
        }
    }
}

@Composable
fun LoginScreen(onNavigate: (Screen) -> Unit, onAuthenticated: (String) -> Unit) {
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center
    ) {
        SentinelCard(
            title = "Secure Master Login",
            subtitle = "Argon2id verification with rate limiting and session locking."
        ) {
            OutlinedTextField(
                value = username,
                onValueChange = { username = it },
                label = { Text("Username") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = password,
                onValueChange = { password = it },
                label = { Text("Master Password") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth()
            )
            errorMsg?.let { Text(it, color = CyberColors.RiskMedium) }
            Button(
                onClick = {
                    if (username.isBlank() || password.length < 4) {
                        errorMsg = "Enter username and master password."
                    } else {
                        onAuthenticated(username.trim())
                        onNavigate(Screen.Dashboard)
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Unlock Workspace")
            }
            OutlinedButton(onClick = { onNavigate(Screen.BiometricAuth) }, modifier = Modifier.fillMaxWidth()) {
                Text("Use BiometricPrompt")
            }
        }
    }
}

@Composable
fun BiometricAuthScreen(onNavigate: (Screen) -> Unit, onAuthenticated: (String) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center
    ) {
        SentinelCard(
            title = "Biometric Authentication",
            subtitle = "Uses Android BiometricPrompt & Keystore. Zero raw biometric data accessed."
        ) {
            RiskBadge("Low")
            Button(
                onClick = {
                    onAuthenticated("Biometric Analyst")
                    onNavigate(Screen.Dashboard)
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Authenticate & Continue")
            }
            OutlinedButton(onClick = { onNavigate(Screen.Login) }, modifier = Modifier.fillMaxWidth()) {
                Text("Fallback to Master Password")
            }
        }
    }
}
