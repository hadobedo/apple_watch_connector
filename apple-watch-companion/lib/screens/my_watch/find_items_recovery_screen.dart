import 'dart:async';
import 'dart:convert';
import 'package:flutter/cupertino.dart';
import '../../services/apple_plugin_client.dart';
import '../../l10n/strings.dart';
import 'watch_enrollment_screen.dart';

class FindItemsRecoveryScreen extends StatefulWidget {
  const FindItemsRecoveryScreen({super.key});
  @override
  State<FindItemsRecoveryScreen> createState() =>
      _FindItemsRecoveryScreenState();
}

class _FindItemsRecoveryScreenState extends State<FindItemsRecoveryScreen> {
  final _password = TextEditingController();
  final _appleCode = TextEditingController();
  final _deviceCode = TextEditingController();
  bool _busy = true, _requestedCode = false;
  String _status = 'CHECKING', _stage = '';
  List<Map<String, dynamic>> _options = [];
  String? _selected;
  int _generation = 0;

  @override
  void initState() {
    super.initState();
    unawaited(_send('appleAuthRecoveryStatus'));
  }

  @override
  void dispose() {
    _generation++;
    for (final controller in [_password, _appleCode, _deviceCode]) {
      controller.clear();
      controller.dispose();
    }
    unawaited(
      ApplePluginClient.appleRecovery(
        'appleAuthRecoveryClose',
      ).catchError((_) => <String, dynamic>{'status': 'UNAVAILABLE'}),
    );
    super.dispose();
  }

  Future<void> _send(String method, [Map<String, dynamic>? args]) async {
    final generation = ++_generation;
    setState(() => _busy = true);
    try {
      final reply = await ApplePluginClient.appleRecovery(method, args);
      if (!mounted || generation != _generation) return;
      final choices = reply['recoveryOptions'];
      final decoded = choices is String ? jsonDecode(choices) : null;
      setState(() {
        _status = reply['status'] as String? ?? 'UNAVAILABLE';
        _stage = [
          reply['stage'],
          reply['serverCode'],
        ].where((value) => value != null).join(' · ');
        _options = decoded is List
            ? decoded
                  .map((value) => Map<String, dynamic>.from(value as Map))
                  .toList()
            : [];
        _selected = null;
        _deviceCode.clear();
      });
    } catch (_) {
      if (mounted && generation == _generation) {
        setState(() {
          _status = 'UNAVAILABLE';
          _options = [];
          _selected = null;
        });
      }
    } finally {
      args?.clear();
      if (mounted && generation == _generation) setState(() => _busy = false);
    }
  }

  void _authorize() {
    if (_password.text.isEmpty) return;
    final args = {'password': _password.text};
    _password.clear();
    _requestedCode = false;
    unawaited(_send('appleAuthRecoveryStart', args));
  }

  void _verifyApple() {
    if (!RegExp(r'^\d{6}$').hasMatch(_appleCode.text)) return;
    final args = {'verificationCode': _appleCode.text};
    _appleCode.clear();
    unawaited(_send('appleAuthRecoveryVerifyCode', args));
  }

  void _verifyDevice() {
    if (_selected == null || _deviceCode.text.isEmpty) return;
    final args = {
      'recoveryOption': _selected!,
      'devicePasscode': _deviceCode.text,
    };
    _deviceCode.clear();
    unawaited(_send('appleAuthRecoveryVerifyDevice', args));
  }

  String get _message => switch (_status) {
    'CHECKING' => 'Checking saved recovery…',
    'RECOVERY_APPLE_CODE_REQUIRED' =>
      'Enter the six-digit verification code from your trusted Apple device.',
    'RECOVERY_DEVICE_REQUIRED' =>
      'Choose a device you recognize. Enter the screen-lock code or login password that device used when this recovery record was saved.',
    'RECOVERY_VERIFIED' =>
      'Trusted-device recovery verified and saved encrypted on this Android for up to 24 hours. Watch enrollment is still pending; Find Items is not enabled yet.',
    'RECOVERY_REPLY_PENDING' =>
      'Recovery material was saved encrypted, but verification is incomplete. Recheck saved recovery without submitting another code.',
    'RECOVERY_AUTH_EXPIRED' =>
      'Apple authorization expired. Authorize again before selecting a device.',
    'RECOVERY_NO_VERIFIED_DEVICE' =>
      'No recovery device could be matched to a verified keychain peer. No device code was submitted.',
    'RECOVERY_ACCOUNT_REQUIRED' => 'Save your Apple Account on Android first.',
    'RECOVERY_CLOSED' =>
      'Recovery cancelled. Saved Android sign-in and Watch pairing are retained.',
    'RECOVERY_FAILED' || 'RECOVERY_AUTH_REFUSED' =>
      'Recovery did not complete. No automatic retry was made. $_stage',
    'UNAVAILABLE' || 'TIMEOUT' || 'BUSY' || 'AUTH_PROCESS_UNAVAILABLE' =>
      'Recovery is unavailable. Recheck saved recovery before making another attempt.',
    _ =>
      'Authorize with your Apple Account password to list trusted recovery devices. The next step uses the selected device’s screen-lock code or login password.',
  };

  @override
  Widget build(BuildContext context) {
    final appleCode = _status == 'RECOVERY_APPLE_CODE_REQUIRED';
    final device = _status == 'RECOVERY_DEVICE_REQUIRED';
    final complete =
        _status == 'RECOVERY_VERIFIED' || _status == 'RECOVERY_REPLY_PENDING';
    return CupertinoPageScaffold(
      navigationBar: CupertinoNavigationBar(
        middle: Text(Strings.of(context).applePluginFindMy),
      ),
      child: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(20),
          children: [
            const Text(
              'Recover encrypted item access',
              style: TextStyle(fontSize: 22, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 12),
            Text(_message, key: const Key('find-items-recovery-status')),
            if (_busy)
              const Padding(
                padding: EdgeInsets.all(20),
                child: CupertinoActivityIndicator(),
              ),
            if (!_busy &&
                !appleCode &&
                !device &&
                !complete &&
                _status != 'RECOVERY_ACCOUNT_REQUIRED') ...[
              const SizedBox(height: 16),
              CupertinoTextField(
                key: const Key('recovery-apple-password'),
                controller: _password,
                placeholder: Strings.of(context).applePluginAccountPassword,
                obscureText: true,
                autocorrect: false,
                enableSuggestions: false,
                maxLength: 16384,
              ),
              CupertinoButton.filled(
                onPressed: _authorize,
                child: Text(Strings.of(context).applePluginAuthorizeRecovery),
              ),
            ],
            if (!_busy && appleCode) ...[
              const SizedBox(height: 16),
              CupertinoTextField(
                key: const Key('recovery-apple-code'),
                controller: _appleCode,
                placeholder: Strings.of(context).applePluginVerificationCode,
                obscureText: true,
                keyboardType: TextInputType.number,
                maxLength: 6,
                autocorrect: false,
                enableSuggestions: false,
              ),
              CupertinoButton.filled(
                onPressed: _verifyApple,
                child: Text(Strings.of(context).applePluginVerifyAppleCode),
              ),
              CupertinoButton(
                onPressed: _requestedCode
                    ? null
                    : () {
                        _requestedCode = true;
                        unawaited(_send('appleAuthRecoveryRequestCode'));
                      },
                child: Text(Strings.of(context).applePluginRequestCode),
              ),
            ],
            if (!_busy && device) ...[
              const SizedBox(height: 16),
              for (final option in _options)
                CupertinoListTile(
                  key: ValueKey(option['id']),
                  title: Text(option['name'] as String? ?? 'Trusted device'),
                  subtitle: Text(
                    [option['model'], option['time']]
                        .whereType<String>()
                        .where((text) => text.isNotEmpty)
                        .join(' · '),
                  ),
                  trailing: _selected == option['id']
                      ? const Icon(CupertinoIcons.check_mark)
                      : null,
                  onTap: () => setState(() {
                    _selected = option['id'] as String;
                    _deviceCode.clear();
                  }),
                ),
              if (_selected != null) ...[
                const SizedBox(height: 12),
                CupertinoTextField(
                  key: const Key('recovery-device-code'),
                  controller: _deviceCode,
                  placeholder: 'Selected device’s code or login password',
                  obscureText: true,
                  autocorrect: false,
                  enableSuggestions: false,
                  maxLength: 1024,
                ),
                CupertinoButton.filled(
                  onPressed: _verifyDevice,
                  child: Text(
                    Strings.of(context).applePluginVerifyTrustedDevice,
                  ),
                ),
              ],
            ],
            if (!_busy)
              CupertinoButton(
                onPressed: () => _send('appleAuthRecoveryStatus'),
                child: const Text('Recheck saved recovery'),
              ),
            if (!_busy && _status == 'RECOVERY_VERIFIED')
              CupertinoButton.filled(
                onPressed: () => Navigator.of(context).push(
                  CupertinoPageRoute<void>(
                    builder: (_) => const WatchEnrollmentScreen(),
                  ),
                ),
                child: const Text('Finish Find Items setup'),
              ),
            CupertinoButton(
              onPressed: _status == 'RECOVERY_CLOSED'
                  ? null
                  : () {
                      _password.clear();
                      _appleCode.clear();
                      _deviceCode.clear();
                      unawaited(_send('appleAuthRecoveryCancel'));
                    },
              child: const Text('Cancel and remove recovery'),
            ),
          ],
        ),
      ),
    );
  }
}
