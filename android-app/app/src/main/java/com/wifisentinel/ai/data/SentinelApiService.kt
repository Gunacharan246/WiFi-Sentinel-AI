package com.wifisentinel.ai.data

import okhttp3.OkHttpClient
import okhttp3.ResponseBody
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.POST
import retrofit2.http.Path
import java.util.concurrent.TimeUnit

data class LoginPayload(
    val username: String,
    val master_password: String,
    val device_id: String,
    val device_name: String,
    val platform: String = "android"
)

data class TokenResponseDto(
    val access_token: String,
    val token_type: String,
    val username: String,
    val idle_timeout_minutes: Int
)

data class NetworkTelemetryDto(
    val ssid: String,
    val bssid: String,
    val security_protocol: String,
    val cipher: String,
    val signal_dbm: Int,
    val frequency_mhz: Int?,
    val channel: Int?,
    val is_hidden: Boolean = false
)

data class ScanBatchDto(val networks: List<NetworkTelemetryDto>)

data class AiAssessPayload(val network: NetworkTelemetryDto)

data class AiAssessResultDto(
    val ssid: String,
    val predicted_risk_level: String,
    val risk_confidence: Double,
    val predicted_security_score: Int,
    val is_anomaly: Boolean,
    val anomaly_note: String,
    val risk_explanation: String,
    val recommendations: List<String>,
    val model_backend: String,
    val disclaimer: String
)

data class UserProfileDto(
    val user_id: Int,
    val username: String,
    val is_active: Boolean,
    val authorized_device_count: Int,
    val scan_count: Int
)

/**
 * Retrofit client communicating with the FastAPI backend over HTTPS.
 * Never transmits Wi-Fi passwords or local vault secrets.
 */
interface SentinelApiService {
    @POST("api/v1/auth/login")
    suspend fun login(@Body body: LoginPayload): TokenResponseDto

    @POST("api/v1/auth/logout")
    suspend fun logout(@Header("Authorization") bearer: String): Map<String, String>

    @GET("api/v1/profile/me")
    suspend fun getProfile(@Header("Authorization") bearer: String): UserProfileDto

    @POST("api/v1/scans/")
    suspend fun submitScans(
        @Header("Authorization") bearer: String,
        @Body body: ScanBatchDto
    ): List<Map<String, Any>>

    @POST("api/v1/ai/assess")
    suspend fun assessAi(
        @Header("Authorization") bearer: String,
        @Body body: AiAssessPayload
    ): AiAssessResultDto

    @GET("api/v1/reports/{reportId}/pdf")
    suspend fun downloadReportPdf(
        @Header("Authorization") bearer: String,
        @Path("reportId") reportId: Int
    ): ResponseBody

    companion object {
        fun create(httpsBaseUrl: String): SentinelApiService {
            require(httpsBaseUrl.startsWith("https://")) {
                "HTTPS is required for remote API communication."
            }
            val okHttp = OkHttpClient.Builder()
                .connectTimeout(10, TimeUnit.SECONDS)
                .readTimeout(15, TimeUnit.SECONDS)
                .build()
            return Retrofit.Builder()
                .baseUrl(if (httpsBaseUrl.endsWith("/")) httpsBaseUrl else "$httpsBaseUrl/")
                .client(okHttp)
                .addConverterFactory(GsonConverterFactory.create())
                .build()
                .create(SentinelApiService::class.java)
        }
    }
}
