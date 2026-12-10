package local.eclipse.cctv

import android.os.Build
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.security.keystore.UserNotAuthenticatedException
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.Executors

/**
 * Hardware-backed, non-exportable P-256 device key (supervisor finding F-02).
 *
 * - Generated inside the Android Keystore; StrongBox (secure element) when available, TEE otherwise.
 * - PURPOSE_SIGN only, SHA-256 only. The private key material never reaches the app process.
 * - Optional user-authentication binding: BIOMETRIC_STRONG or device credential, valid for
 *   [auth_validity_s] seconds after an unlock (the BiometricPrompt shown by local_auth), and
 *   invalidated when new biometrics are enrolled.
 * - Returns the X.509 SubjectPublicKeyInfo and ASN.1 DER signatures (Dart converts to P1363).
 */
class DeviceKeyPlugin : MethodChannel.MethodCallHandler {
    private val worker = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        val alias = call.argument<String>("alias") ?: return result.error("bad_args", "alias required", null)
        worker.execute {
            try {
                val out: Any? = when (call.method) {
                    "create" -> create(alias, call.argument<Boolean>("user_auth") ?: true, call.argument<Int>("auth_validity_s") ?: 300)
                    "load" -> load(alias)
                    "sign" -> sign(alias, call.argument<ByteArray>("data") ?: throw IllegalArgumentException("data required"))
                    "delete" -> { keyStore().deleteEntry(alias); null }
                    "unlock" -> true // Android: authorisation comes from local_auth's BiometricPrompt
                    else -> { main.post { result.notImplemented() }; return@execute }
                }
                main.post { result.success(out) }
            } catch (e: UserNotAuthenticatedException) {
                main.post { result.error("auth_required", "user authentication required", null) }
            } catch (e: KeyPermanentlyInvalidatedException) {
                main.post { result.error("key_invalidated", "key invalidated (biometrics changed)", null) }
            } catch (e: Exception) {
                main.post { result.error("keystore", e.javaClass.simpleName, null) } // no key material / data in messages
            }
        }
    }

    private fun spec(alias: String, userAuth: Boolean, validity: Int, strongBox: Boolean): KeyGenParameterSpec {
        val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
        if (userAuth) {
            b.setUserAuthenticationRequired(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                b.setUserAuthenticationParameters(validity, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
            } else {
                @Suppress("DEPRECATION")
                b.setUserAuthenticationValidityDurationSeconds(validity)
            }
            b.setInvalidatedByBiometricEnrollment(true)
        }
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) b.setIsStrongBoxBacked(true)
        return b.build()
    }

    private fun create(alias: String, userAuth: Boolean, validity: Int): Map<String, Any?> {
        keyStore().deleteEntry(alias)
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        try {
            gen.initialize(spec(alias, userAuth, validity, strongBox = true))
            gen.generateKeyPair()
        } catch (e: StrongBoxUnavailableException) {
            gen.initialize(spec(alias, userAuth, validity, strongBox = false))
            gen.generateKeyPair()
        }
        return load(alias) ?: throw IllegalStateException("key not persisted")
    }

    private fun load(alias: String): Map<String, Any?>? {
        val ks = keyStore()
        val cert = ks.getCertificate(alias) ?: return null
        val priv = ks.getKey(alias, null) as? PrivateKey ?: return null
        val info = KeyFactory.getInstance(priv.algorithm, "AndroidKeyStore").getKeySpec(priv, KeyInfo::class.java)
        val level: String
        val hardware: Boolean
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            level = when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                else -> "unknown"
            }
            hardware = level == "strongbox" || level == "tee"
        } else {
            @Suppress("DEPRECATION")
            hardware = info.isInsideSecureHardware
            level = if (hardware) "tee" else "software"
        }
        return mapOf(
            "public" to cert.publicKey.encoded, // SubjectPublicKeyInfo DER
            "hardware" to hardware,
            "strongbox" to (level == "strongbox"),
            "user_auth" to info.isUserAuthenticationRequired,
            "level" to level,
        )
    }

    private fun sign(alias: String, data: ByteArray): ByteArray {
        val priv = keyStore().getKey(alias, null) as? PrivateKey ?: throw IllegalStateException("no device key")
        val s = Signature.getInstance("SHA256withECDSA")
        s.initSign(priv) // throws UserNotAuthenticatedException / KeyPermanentlyInvalidatedException
        s.update(data)
        return s.sign() // ASN.1 DER
    }
}
