# Playbook: mobile — iOS & Android client security

**Pre-scan rules:** `ios-*`, `android-*` · **CWE:** 312, 319, 925, 926, 749, 939, 295 · **OWASP MASVS**

Run only when the repo contains a mobile app (Swift/Obj-C, Kotlin/Java Android,
React Native, Flutter, Expo, Capacitor/Cordova). Remember: **everything shipped in
the app is readable by attackers** (see `secrets.md`), and server APIs must not
trust the client.

## Checklist

1. **Data storage** — tokens/passwords/PII in `UserDefaults`, `SharedPreferences`,
   `AsyncStorage`, SQLite/Realm unencrypted, plain files, logs, or pasteboard.
   ✓ Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, not `...Always`),
   Android Keystore / `EncryptedSharedPreferences`, `expo-secure-store`,
   `flutter_secure_storage`.
2. **Network** — iOS `NSAllowsArbitraryLoads`/exception domains allowing HTTP;
   Android `usesCleartextTraffic="true"`, permissive `network_security_config`
   (`cleartextTrafficPermitted`, user CAs trusted in release); custom TrustManagers /
   `URLSession` delegates accepting any certificate; pinning bypass toggles left on.
3. **Exported components (Android)** — `android:exported="true"` activities/services/
   receivers/providers without permissions; `ContentProvider` path traversal
   (`openFile` with user paths); `PendingIntent` mutable/implicit; intent redirection.
4. **Deep links & URL schemes** — custom schemes / App Links / Universal Links that
   perform actions or load URLs without validation (account takeover via OAuth
   redirect to a hijackable scheme, open redirect into WebView).
5. **WebViews** — `setJavaScriptEnabled(true)` + `addJavascriptInterface` with
   untrusted content; `setAllowFileAccess`/`setAllowUniversalAccessFromFileURLs`;
   loading URLs from intents/deep links; iOS `WKWebView` message handlers exposing
   native functions; RN `WebView` `originWhitelist={['*']}` + `onMessage` trust.
6. **Debug & build** — `android:debuggable="true"`, `android:allowBackup="true"`
   with sensitive data, release builds with logging of tokens, test endpoints, or
   feature flags that unlock admin functions.
7. **Client-side enforcement** — premium/role checks, price calculations, or
   jailbreak/root detection treated as security boundaries.
8. **Auth flows** — OAuth without PKCE, tokens in URLs, biometric checks that only
   gate UI (`LAContext` result not bound to a Keychain item).
9. **Third-party SDKs** — analytics SDKs receiving PII; outdated SDKs with known issues.

## Recon

Read `Info.plist`, `*.entitlements`, `AndroidManifest.xml`,
`network_security_config.xml`, `app.json`/`app.config.*` (Expo), `capacitor.config.*`,
and grep: `UserDefaults`, `SharedPreferences`, `AsyncStorage`, `Keychain`,
`kSecAttrAccessible`, `WebView`, `addJavascriptInterface`, `exported`, `scheme`,
`openURL`, `Linking`, `TrustManager`, `URLSessionDelegate`, `Log.d`, `print(`.

**Gate:** no mobile code → empty file, stop.

## Severity

Exported component or deep link leading to account takeover/data theft → high.
Tokens in insecure storage → medium. Cleartext traffic for API calls → medium/high.
`allowBackup` with tokens → medium. Debuggable release → medium.
