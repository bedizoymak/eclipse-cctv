import Flutter
import Foundation
import LocalAuthentication
import Security

/// Secure Enclave P-256 device key (supervisor finding F-02).
///
/// - Created with kSecAttrTokenIDSecureEnclave: the private key is generated in and never leaves
///   the Secure Enclave; only a reference is returned to the app.
/// - Access control: .privateKeyUsage plus .biometryCurrentSet (falls back to .devicePasscode when
///   no biometry is enrolled). .biometryCurrentSet invalidates the key when Face ID / Touch ID
///   enrolment changes -> the app treats that as revocation and asks to re-link.
/// - `unlock` evaluates an LAContext with a 5-minute reuse window; signing passes that context
///   (kSecUseAuthenticationContext) so the user authenticates once per window, not per signature.
/// - Signatures are ASN.1 DER (.ecdsaSignatureMessageX962SHA256); Dart converts them to P1363.
final class DeviceKeyPlugin {
  private var context: LAContext?
  private let queue = DispatchQueue(label: "eclipse.devicekey")
  private let reuse: TimeInterval = 300

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any] ?? [:]
    let alias = (args["alias"] as? String) ?? ""
    let tag = Data(("local.eclipse.cctv." + alias).utf8)
    queue.async {
      let reply: (Any?) -> Void = { v in DispatchQueue.main.async { result(v) } }
      switch call.method {
      case "create":
        reply(self.create(tag: tag, userAuth: (args["user_auth"] as? Bool) ?? true))
      case "load":
        reply(self.load(tag: tag))
      case "delete":
        SecItemDelete(self.query(tag: tag) as CFDictionary)
        UserDefaults.standard.removeObject(forKey: "eclipse.key.userauth")
        reply(nil)
      case "unlock":
        reply(self.unlock(reason: (args["reason"] as? String) ?? "Unlock Eclipse"))
      case "sign":
        guard let data = (args["data"] as? FlutterStandardTypedData)?.data else {
          reply(FlutterError(code: "bad_args", message: "data required", details: nil)); return
        }
        reply(self.sign(tag: tag, data: data))
      default:
        reply(FlutterMethodNotImplemented)
      }
    }
  }

  private func query(tag: Data) -> [String: Any] {
    [kSecClass as String: kSecClassKey,
     kSecAttrApplicationTag as String: tag,
     kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom]
  }

  private func create(tag: Data, userAuth: Bool) -> Any? {
    SecItemDelete(query(tag: tag) as CFDictionary)
    var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
    if userAuth {
      let la = LAContext()
      var err: NSError?
      flags.insert(la.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) ? .biometryCurrentSet : .devicePasscode)
    }
    var cfErr: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &cfErr) else {
      return FlutterError(code: "keystore", message: "access control", details: nil)
    }
    let attrs: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: tag,
        kSecAttrAccessControl as String: access,
      ],
    ]
    guard SecKeyCreateRandomKey(attrs as CFDictionary, &cfErr) != nil else {
      // Simulator / devices without a Secure Enclave end here: no software fallback.
      return FlutterError(code: "keystore", message: "secure enclave unavailable", details: nil)
    }
    UserDefaults.standard.set(userAuth, forKey: "eclipse.key.userauth")
    return load(tag: tag)
  }

  private func keyRef(tag: Data, context: LAContext?) -> SecKey? {
    var q = query(tag: tag)
    q[kSecReturnRef as String] = true
    if let c = context { q[kSecUseAuthenticationContext as String] = c }
    var item: CFTypeRef?
    guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess, let it = item else { return nil }
    return (it as! SecKey) // swiftlint:disable:this force_cast
  }

  private func load(tag: Data) -> Any? {
    guard let priv = keyRef(tag: tag, context: nil), let pub = SecKeyCopyPublicKey(priv),
          let raw = SecKeyCopyExternalRepresentation(pub, nil) as Data? else { return nil }
    // raw = 65-byte uncompressed point (04||X||Y); Dart wraps it into SubjectPublicKeyInfo.
    return [
      "public": FlutterStandardTypedData(bytes: raw),
      "hardware": true,
      "strongbox": true,
      "user_auth": UserDefaults.standard.bool(forKey: "eclipse.key.userauth"),
      "level": "secure_enclave",
    ] as [String: Any]
  }

  private func unlock(reason: String) -> Any? {
    let la = LAContext()
    la.touchIDAuthenticationAllowableReuseDuration = reuse
    let policy: LAPolicy = UserDefaults.standard.bool(forKey: "eclipse.key.userauth")
      ? .deviceOwnerAuthenticationWithBiometrics : .deviceOwnerAuthentication
    let sem = DispatchSemaphore(value: 0)
    var ok = false
    la.evaluatePolicy(policy, localizedReason: reason) { success, _ in ok = success; sem.signal() }
    sem.wait()
    if ok { context = la }
    return ok
  }

  private func sign(tag: Data, data: Data) -> Any? {
    guard let key = keyRef(tag: tag, context: context) else {
      return FlutterError(code: "key_invalidated", message: "device key missing", details: nil)
    }
    var err: Unmanaged<CFError>?
    guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data as CFData, &err) as Data? else {
      let code = (err?.takeRetainedValue() as Error? as NSError?)?.code ?? 0
      if code == Int(errSecAuthFailed) || code == Int(errSecUserCanceled) || code == LAError.userCancel.rawValue {
        return FlutterError(code: "auth_required", message: "user authentication required", details: nil)
      }
      return FlutterError(code: "keystore", message: "sign failed (\(code))", details: nil)
    }
    return FlutterStandardTypedData(bytes: sig)
  }
}
