import 'package:flutter/services.dart';

/// Optional Apple Services APK. Requests go directly from Companion to it.
abstract final class ApplePluginClient {
  static const _channel = MethodChannel(
    'dev.applewatchandroid.companion/apple_plugin',
  );

  static Future<bool> installed() async {
    try {
      return await _channel.invokeMethod<bool>('available') ?? false;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  static Future<Map<String, dynamic>> request(
    String method, [
    Map<String, dynamic>? arguments,
  ]) async {
    try {
      final result = await _channel.invokeMapMethod<String, dynamic>(
        method,
        arguments,
      );
      return result ?? const {'status': 'UNAVAILABLE'};
    } on PlatformException {
      return const {'status': 'UNAVAILABLE'};
    } on MissingPluginException {
      return const {'status': 'UNAVAILABLE'};
    }
  }

  static Future<String> appleAuthentication(
    String method, [
    Map<String, dynamic>? arguments,
  ]) async =>
      (await request(method, arguments))['status'] as String? ?? 'UNAVAILABLE';

  static Future<Map<String, dynamic>> watchAppInstallStatus() =>
      request('getWatchAppInstallStatus');

  static Future<Map<String, dynamic>> watchAppOperation(
    String method, [
    Map<String, dynamic>? arguments,
  ]) => request(method, arguments);

  static Future<Map<String, dynamic>> appleRecovery(
    String method, [
    Map<String, dynamic>? arguments,
  ]) => request(method, arguments);

  static Future<Map<String, dynamic>> appleEnrollment(
    String method, [
    Map<String, dynamic>? arguments,
  ]) => request(method, arguments);

  static Future<void> openWatchAppInstaller() =>
      request('openWatchAppInstaller');
}
