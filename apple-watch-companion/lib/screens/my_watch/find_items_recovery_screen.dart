import 'dart:async';
import 'dart:convert';

import 'package:flutter/cupertino.dart';

import '../../l10n/strings.dart';
import '../../services/apple_plugin_client.dart';
import '../../theme/companion_spacing.dart';
import '../../theme/ios_colors.dart';
import '../../widgets/ios_list_section.dart';
import '../../widgets/ios_list_tile.dart';
import '../../widgets/ios_nav_bar.dart';
import '../../widgets/liquid_glass/liquid_glass_tab_bar.dart';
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

  String _message(AppLocalizations s) => switch (_status) {
    'CHECKING' => s.applePluginRecoveryChecking,
    'RECOVERY_APPLE_CODE_REQUIRED' => s.applePluginEnterTrustedCode,
    'RECOVERY_DEVICE_REQUIRED' => s.applePluginRecoveryChooseDevice,
    'RECOVERY_VERIFIED' => s.applePluginRecoveryVerified,
    'RECOVERY_REPLY_PENDING' => s.applePluginRecoveryReplyPending,
    'RECOVERY_AUTH_EXPIRED' => s.applePluginRecoveryAuthExpired,
    'RECOVERY_NO_VERIFIED_DEVICE' => s.applePluginRecoveryNoDevice,
    'RECOVERY_ACCOUNT_REQUIRED' => s.applePluginRecoveryAccountRequired,
    'RECOVERY_CLOSED' => s.applePluginRecoveryClosed,
    'RECOVERY_FAILED' || 'RECOVERY_AUTH_REFUSED' =>
      _stage.isEmpty
          ? s.applePluginRecoveryFailed
          : '${s.applePluginRecoveryFailed} $_stage',
    'UNAVAILABLE' ||
    'TIMEOUT' ||
    'BUSY' ||
    'AUTH_PROCESS_UNAVAILABLE' => s.applePluginRecoveryUnavailable,
    _ => s.applePluginRecoveryIntro,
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
    final appleCode = _status == 'RECOVERY_APPLE_CODE_REQUIRED';
    final device = _status == 'RECOVERY_DEVICE_REQUIRED';
    final complete =
        _status == 'RECOVERY_VERIFIED' || _status == 'RECOVERY_REPLY_PENDING';
    final bottomClearance = LiquidGlassChromeScope.bottomClearanceOf(context);
    return CupertinoPageScaffold(
      backgroundColor: IosColors.systemBackground,
      navigationBar: iosNavigationBar(
        title: s.applePluginFindMy,
        previousPageTitle: s.myWatch,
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
                  header: s.applePluginRecoveryTitle,
                  footer: _message(s),
                  children: [
                    if (_busy)
                      IosListTile(
                        title: s.applePluginWorking,
                        showChevron: false,
                        trailing: const CupertinoActivityIndicator(),
                      ),
                    if (!_busy &&
                        !appleCode &&
                        !device &&
                        !complete &&
                        _status != 'RECOVERY_ACCOUNT_REQUIRED') ...[
                      _secretField(
                        key: const Key('recovery-apple-password'),
                        controller: _password,
                        placeholder: s.applePluginAccountPassword,
                        maxLength: 16384,
                      ),
                      _action(s.applePluginAuthorizeRecovery, _authorize),
                    ],
                    if (!_busy && appleCode) ...[
                      _secretField(
                        key: const Key('recovery-apple-code'),
                        controller: _appleCode,
                        placeholder: s.applePluginVerificationCode,
                        keyboardType: TextInputType.number,
                        maxLength: 6,
                      ),
                      _action(s.applePluginVerifyAppleCode, _verifyApple),
                      _action(s.applePluginRequestCode, () {
                        _requestedCode = true;
                        unawaited(_send('appleAuthRecoveryRequestCode'));
                      }, enabled: !_requestedCode),
                    ],
                    if (!_busy && device) ...[
                      for (final option in _options)
                        IosListTile(
                          key: ValueKey(option['id']),
                          title:
                              option['name'] as String? ??
                              s.applePluginTrustedDevice,
                          subtitle: [option['model'], option['time']]
                              .whereType<String>()
                              .where((text) => text.isNotEmpty)
                              .join(' · '),
                          reserveLeadingCheckmarkSlot: true,
                          showLeadingCheckmark: _selected == option['id'],
                          showChevron: false,
                          onTap: () => setState(() {
                            _selected = option['id'] as String;
                            _deviceCode.clear();
                          }),
                        ),
                      if (_selected != null) ...[
                        _secretField(
                          key: const Key('recovery-device-code'),
                          controller: _deviceCode,
                          placeholder: s.applePluginDeviceCodePlaceholder,
                          maxLength: 1024,
                        ),
                        _action(
                          s.applePluginVerifyTrustedDevice,
                          _verifyDevice,
                        ),
                      ],
                    ],
                    if (!_busy)
                      _action(
                        s.applePluginRecheckRecovery,
                        () => _send('appleAuthRecoveryStatus'),
                      ),
                  ],
                ),
                if (!_busy && _status == 'RECOVERY_VERIFIED')
                  IosListSection(
                    children: [
                      IosListTile(
                        title: s.applePluginEnroll,
                        icon: CupertinoIcons.location_fill,
                        iconBackgroundColor: IosColors.systemGreen,
                        onTap: () => Navigator.of(context).push(
                          CupertinoPageRoute<void>(
                            builder: (_) => const WatchEnrollmentScreen(),
                          ),
                        ),
                      ),
                    ],
                  ),
                IosListSection(
                  children: [
                    IosListTile(
                      title: s.applePluginCancelRemoveRecovery,
                      isDestructive: true,
                      showChevron: false,
                      enabled: _status != 'RECOVERY_CLOSED',
                      onTap: () {
                        _password.clear();
                        _appleCode.clear();
                        _deviceCode.clear();
                        unawaited(_send('appleAuthRecoveryCancel'));
                      },
                    ),
                  ],
                ),
                SizedBox(height: bottomClearance),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
