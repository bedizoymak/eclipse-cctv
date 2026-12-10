import Flutter
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate {
  private let deviceKey = DeviceKeyPlugin()

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    GeneratedPluginRegistrant.register(with: self)
    if let controller = window?.rootViewController as? FlutterViewController {
      let channel = FlutterMethodChannel(name: "eclipse.cctv/device_key", binaryMessenger: controller.binaryMessenger)
      channel.setMethodCallHandler { [weak self] call, result in self?.deviceKey.handle(call, result: result) }
    }
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }
}
