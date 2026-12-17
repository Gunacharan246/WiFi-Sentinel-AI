# Keep Retrofit/Gson models intact in release builds
-keepclassmembers class * {
    @com.google.gson.annotations.SerializedName <fields>;
}
