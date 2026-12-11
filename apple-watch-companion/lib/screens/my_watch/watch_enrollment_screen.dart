import 'dart:async';

import 'package:flutter/cupertino.dart';

import '../../l10n/strings.dart';
import '../../services/apple_plugin_client.dart';
import '../../theme/companion_spacing.dart';
import '../../theme/ios_colors.dart';
import '../../widgets/ios_list_section.dart';
import '../../widgets/ios_list_tile.dart';
import '../../widgets/ios_nav_bar.dart';
import '../../widgets/liquid_glass/liquid_glass_tab_bar.dart';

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

  String _message(AppLocalizations s) => switch (_status) {
    'CHECKING' => s.applePluginEnrollChecking,
    'WATCH_ENROLL_AUTH_REQUIRED' ||
    'WATCH_ENROLL_CLOSED' => s.applePluginEnrollAuthorize,
    'WATCH_ENROLL_CODE_REQUIRED' => s.applePluginEnterTrustedCode,
    'WATCH_ENROLL_VOUCHER_ISSUED' ||
    'WATCH_ENROLL_WAITING_FOR_WATCH' => s.applePluginEnrollWaiting,
    'WATCH_ENROLL_PEER_REGISTERED' => s.applePluginEnrollRegistered,
    'WATCH_ENROLL_RECOVERY_REQUIRED' => s.applePluginEnrollRecoveryRequired,
    'WATCH_ENROLL_AUTH_EXPIRED' => s.applePluginEnrollAuthExpired,
    'WATCH_NOT_CONNECTED' => s.applePluginEnrollReconnect,
    _ =>
      _reference.isEmpty
          ? s.applePluginEnrollFailed
          : '${s.applePluginEnrollFailed} '
                '${s.applePluginEnrollReference(_reference)}',
  };

  Widget _secretField({
    required Key key,
    required TextEditingController controller,
    required String placeholder,
    required int maxLength,
    TextInputType? keyboardType,
  }) => CupertinoTextField.borderless(
    key: key,
    controller: controller,
    padding: const EdgeInsets.all(CompanionSpacing.cardInset),
    placeholder: placeholder,
    obscureText: true,
    keyboardType: keyboardType,
    maxLength: maxLength,
    autocorrect: false,
    enableSuggestions: false,
  );

  Widget _action(String title, VoidCallback onTap, {bool enabled = true}) =>
      IosListTile(
        title: title,
        showChevron: false,
        isAccentAction: true,
        enabled: enabled,
        onTap: onTap,
      );

  @override
  Widget build(BuildContext context) {
    final s = Strings.of(context);
    final codeRequired = _status == 'WATCH_ENROLL_CODE_REQUIRED';
    final registered = _status == 'WATCH_ENROLL_PEER_REGISTERED';
    final recoveryRequired = _status == 'WATCH_ENROLL_RECOVERY_REQUIRED';
    final bottomClearance = LiquidGlassChromeScope.bottomClearanceOf(context);
    final actions = [
      if (!_busy &&
          !codeRequired &&
          !_waiting &&
          !registered &&
          !recoveryRequired) ...[
        _secretField(
          key: const Key('enrollment-password'),
          controller: _password,
          placeholder: s.applePluginAccountPassword,
          maxLength: 16384,
        ),
        _action(s.applePluginAuthorizeEnrollment, _start),
      ],
      if (!_busy && codeRequired) ...[
        _secretField(
          key: const Key('enrollment-code'),
          controller: _code,
          placeholder: s.applePluginVerificationCode,
          keyboardType: TextInputType.number,
          maxLength: 6,
        ),
        _action(s.applePluginVerifyAppleCode, _verify),
        _action(s.applePluginRequestCode, () {
          _requestedCode = true;
          unawaited(_send('appleAuthWatchEnrollRequestCode'));
        }, enabled: !_requestedCode),
      ],
      if (!_busy && (_waiting || registered))
        _action(
          s.applePluginCheckWatchRegistration,
          () => _send('appleAuthWatchEnrollStatus'),
        ),
    ];
    return CupertinoPageScaffold(
      backgroundColor: IosColors.systemBackground,
      navigationBar: iosNavigationBar(
        title: s.applePluginEnroll,
        previousPageTitle: s.applePluginFindMy,
      ),
      child: SafeArea(
        bottom: false,
        child: CustomScrollView(
          keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
          physics: const BouncingScrollPhysics(
            parent: AlwaysScrollableScrollPhysics(),
          ),
          slivers: [
            SliverList.list(
              children: [
                IosListSection(
                  footer: s.applePluginEnrollKeepNearby,
                  children: [
                    IosListTile(
                      key: const Key('watch-enrollment-status'),
                      icon: CupertinoIcons.location_fill,
                      iconBackgroundColor: IosColors.systemGreen,
                      title: s.applePluginFindItems,
                      subtitle: _message(s),
                      showChevron: false,
                      trailing: _busy
                          ? const CupertinoActivityIndicator()
                          : null,
                    ),
                  ],
                ),
                if (actions.isNotEmpty) IosListSection(children: actions),
                SizedBox(height: bottomClearance),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
