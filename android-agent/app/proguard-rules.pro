# Keep SoSC UDCA JavaScript bridge and BouncyCastle Ed25519 classes intact
-keepclassmembers class org.sosc.udca.agent.SoscJsHardwareBridge {
    @android.webkit.JavascriptInterface <methods>;
}
-keep class org.bouncycastle.** { *; }
