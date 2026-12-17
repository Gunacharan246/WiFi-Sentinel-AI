package com.wifisentinel.ai.domain

import android.content.Context
import android.graphics.Paint
import android.graphics.pdf.PdfDocument
import com.wifisentinel.ai.wifi.DiscoveredNetwork
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class SecurityReportDocument(
    val title: String,
    val scanDate: String,
    val overallScore: Int,
    val riskClassification: String,
    val previewText: String
)

/**
 * Generates downloadable PDF security assessment reports using Android PdfDocument.
 * Never includes passwords, vault secrets, or credentials.
 */
object PdfReportGenerator {

    fun buildReport(networks: List<DiscoveredNetwork>): SecurityReportDocument {
        val scanDate = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US).format(Date())
        val analyses = networks.map { WifiSecurityAnalyzer.analyze(it) }
        val avgScore = if (analyses.isEmpty()) 0 else analyses.sumOf { it.securityScore } / analyses.size
        val risk = when {
            avgScore >= 80 -> "Low"
            avgScore >= 55 -> "Medium"
            avgScore >= 30 -> "High"
            else -> "Critical"
        }

        val sb = StringBuilder()
        sb.appendLine("WiFi Sentinel AI — Security Assessment Report")
        sb.appendLine("Scan Date: $scanDate")
        sb.appendLine("Overall Score: $avgScore/100 ($risk Risk)")
        sb.appendLine()
        sb.appendLine("Network Details:")
        if (analyses.isEmpty()) {
            sb.appendLine("- No networks scanned yet.")
        } else {
            analyses.forEachIndexed { idx, rep ->
                val net = networks[idx]
                sb.appendLine("- ${net.ssid} (${net.bssid}) | ${rep.protocol.displayName} | ${net.rssiDbm} dBm | Score: ${rep.securityScore}/100 (${rep.riskLevel})")
                sb.appendLine("  Assessment: ${rep.encryptionExplanation}")
            }
        }
        sb.appendLine()
        sb.appendLine("Identified Concerns:")
        val concerns = analyses.flatMap { a -> a.weaknesses.map { "${a.ssid}: $it" } }.distinct()
        if (concerns.isEmpty()) sb.appendLine("- None observed in passive beacon metadata.") else concerns.forEach { sb.appendLine("- $it") }

        sb.appendLine()
        sb.appendLine("AI Recommendations:")
        val recs = analyses.flatMap { it.recommendations }.distinct()
        if (recs.isEmpty()) sb.appendLine("- Prefer WPA3 or WPA2-AES with strong 14+ char passphrases.") else recs.forEach { sb.appendLine("- $it") }

        sb.appendLine()
        sb.appendLine("Summary: Assessed ${networks.size} network(s). Zero passwords or credentials are included.")

        return SecurityReportDocument(
            title = "WiFi Sentinel AI — Security Assessment Report",
            scanDate = scanDate,
            overallScore = avgScore,
            riskClassification = risk,
            previewText = sb.toString()
        )
    }

    fun exportPdf(context: Context, doc: SecurityReportDocument, fileName: String = "wifi_sentinel_report.pdf"): File {
        val pdf = PdfDocument()
        val pageInfo = PdfDocument.PageInfo.Builder(595, 842, 1).create()
        val page = pdf.startPage(pageInfo)
        val paint = Paint().apply { textSize = 11f }
        var y = 48f
        doc.previewText.lines().forEach { line ->
            if (y < 800f) {
                page.canvas.drawText(line.take(90), 36f, y, paint)
                y += 16f
            }
        }
        pdf.finishPage(page)

        val outFile = File(context.filesDir, fileName)
        outFile.outputStream().use { pdf.writeTo(it) }
        pdf.close()
        return outFile
    }
}
