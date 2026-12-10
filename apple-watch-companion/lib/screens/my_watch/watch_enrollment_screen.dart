import 'dart:async';
import 'package:flutter/cupertino.dart';
import '../../services/apple_plugin_client.dart';
import '../../l10n/strings.dart';

class WatchEnrollmentScreen extends StatefulWidget {
  const WatchEnrollmentScreen({super.key});
  @override
  State<WatchEnrollmentScreen> createState() => _WatchEnrollmentScreenState();
}

class _WatchEnrollmentScreenState extends State<WatchEnrollmentScreen> {
  final _password = TextEditingController();
  final _code = TextEditingController();
  Timer? _timer;
  bool _busy = true, _requestedCode = false;
  String _status = 'CHECKING', _reference = '';
  int _generation = 0, _polls = 0;

  @override
  void initState() {
    super.initState();
    unawaited(_send('appleAuthWatchEnrollStatus'));
  }

  @override
  void dispose() {
    _generation++;
    _timer?.cancel();
    _password.clear();
    _password.dispose();
    _code.clear();
    _code.dispose();
    unawaited(
      ApplePluginClient.appleEnrollment(
        'appleAuthWatchEnrollClose',
      ).catchError((_) => <String, dynamic>{'status': 'UNAVAILABLE'}),
    );
    super.dispose();
  }

  bool get _waiting =>
      _status == 'WATCH_ENROLL_VOUCHER_ISSUED' ||
      _status == 'WATCH_ENROLL_WAITING_FOR_WATCH';

  Future<void> _send(String method, [Map<String, dynamic>? args]) async {
    final generation = ++_generation;
    _timer?.cancel();
    setState(() => _busy = true);
    try {
      final reply = await ApplePluginClient.appleEnrollment(method, args);
      if (!mounted || generation != _generation) return;
      setState(() {
        _status = reply['status'] as String? ?? 'UNAVAILABLE';
        _reference = reply['serverCode']?.toString() ?? '';
      });
      if (_waiting && _polls++ < 24) {
        _timer = Timer(const Duration(seconds: 5), () {
          if (mounted) unawaited(_send('appleAuthWatchEnrollStatus'));
        });
      }
    } catch (_) {
      if (mounted && generation == _generation) {
        setState(() => _status = 'UNAVAILABLE');
      }
    } finally {
      args?.clear();
      if (mounted && generation == _generation) setState(() => _busy = false);
    }
  }

  void _start() {
    if (_password.text.isEmpty) return;
    final args = {'password': _password.text};
    _password.clear();
    _requestedCode = false;
    _polls = 0;
    unawaited(_send('appleAuthWatchEnrollStart', args));
  }

  void _verify() {
    if (!RegExp(r'^\d{6}$').hasMatch(_code.text)) return;
    final args = {'verificationCode': _code.text};
    _code.clear();
    unawaited(_send('appleAuthWatchEnrollVerifyCode', args));
  }

  String get _message => switch (_status) {
    'CHECKING' => 'Checking Watch setup…',
    'WATCH_ENROLL_AUTH_REQUIRED' || 'WATCH_ENROLL_CLOSED' =>
      'Authorize your Apple Account to finish encrypted Find Items setup using your saved recovery.',
    'WATCH_ENROLL_CODE_REQUIRED' =>
      'Enter the six-digit verification code from your trusted Apple device.',
    'WATCH_ENROLL_VOUCHER_ISSUED' || 'WATCH_ENROLL_WAITING_FOR_WATCH' =>
      'Waiting for Watch to join your encrypted account…',
    'WATCH_ENROLL_PEER_REGISTERED' =>
      'Watch registered with your encrypted account. Open Find Items on Watch to check your items; encrypted synchronization may take a moment.',
    'WATCH_ENROLL_RECOVERY_REQUIRED' =>
      'Saved recovery expired or is unavailable. Return to Find Items recovery first.',
    'WATCH_ENROLL_AUTH_EXPIRED' =>
      'Temporary authorization expired. Check Find Items on Watch before authorizing another attempt.',
    'WATCH_NOT_CONNECTED' => 'Reconnect Watch before authorizing setup.',
    _ =>
      'Setup did not complete. Pairing and saved sign-in are retained.'
          '${_reference.isEmpty ? '' : ' Apple reference: $_reference.'}',
  };

  @override
  Widget build(BuildContext context) {
    final codeRequired = _status == 'WATCH_ENROLL_CODE_REQUIRED';
    final registered = _status == 'WATCH_ENROLL_PEER_REGISTERED';
    final recoveryRequired = _status == 'WATCH_ENROLL_RECOVERY_REQUIRED';
    return CupertinoPageScaffold(
      navigationBar: CupertinoNavigationBar(
        middle: Text(Strings.of(context).applePluginEnroll),
      ),
      child: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(20),
          children: [
            const Text(
              'Keep Watch worn, unlocked and beside your phone, with Wi-Fi on.',
            ),
            const SizedBox(height: 16),
            Text(_message, key: const Key('watch-enrollment-status')),
            if (_busy)
              const Padding(
                padding: EdgeInsets.all(20),
                child: CupertinoActivityIndicator(),
              ),
            if (!_busy &&
                !codeRequired &&
                !_waiting &&
                !registered &&
                !recoveryRequired) ...[
              const SizedBox(height: 16),
              CupertinoTextField(
                key: const Key('enrollment-password'),
                controller: _password,
                placeholder: Strings.of(context).applePluginAccountPassword,
                obscureText: true,
                autocorrect: false,
                enableSuggestions: false,
                maxLength: 16384,
              ),
              CupertinoButton.filled(
                onPressed: _start,
                child: Text(Strings.of(context).applePluginAuthorizeEnrollment),
              ),
            ],
            if (!_busy && codeRequired) ...[
              const SizedBox(height: 16),
              CupertinoTextField(
                key: const Key('enrollment-code'),
                controller: _code,
                placeholder: Strings.of(context).applePluginVerificationCode,
                obscureText: true,
                keyboardType: TextInputType.number,
                maxLength: 6,
                autocorrect: false,
                enableSuggestions: false,
              ),
              CupertinoButton.filled(
                onPressed: _verify,
                child: Text(Strings.of(context).applePluginVerifyAppleCode),
              ),
              CupertinoButton(
                onPressed: _requestedCode
                    ? null
                    : () {
                        _requestedCode = true;
                        unawaited(_send('appleAuthWatchEnrollRequestCode'));
                      },
                child: Text(Strings.of(context).applePluginRequestCode),
              ),
            ],
            if (!_busy && (_waiting || registered))
              CupertinoButton(
                onPressed: () => _send('appleAuthWatchEnrollStatus'),
                child: Text(
                  Strings.of(context).applePluginCheckWatchRegistration,
                ),
              ),
          ],
        ),
      ),
    );
  }
}
