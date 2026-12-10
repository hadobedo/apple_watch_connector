import 'package:flutter/cupertino.dart';
import '../../widgets/ios_list_section.dart';
import '../../widgets/ios_list_tile.dart';
import '../../services/apple_plugin_client.dart';
import '../../l10n/strings.dart';
import '../../theme/ios_colors.dart';
import 'find_items_recovery_screen.dart';

/// Watch authorization has its own proxied session and verification-code entry.
class AppleAccountScreen extends StatefulWidget {
  const AppleAccountScreen({super.key, this.signingMode = false});
  final bool signingMode;
  @override
  State<AppleAccountScreen> createState() => _AppleAccountScreenState();
}

class _AppleAccountScreenState extends State<AppleAccountScreen> {
  final _username = TextEditingController();
  final _password = TextEditingController();
  final _code = TextEditingController();
  final _trustPassword = TextEditingController();
  final _trustCode = TextEditingController();
  bool _loaded = false;
  String _status = 'NOT_PREPARED';
  String _watchStatus = 'WATCH_ACCOUNT_PENDING';
  bool _busy = false;
  bool _useWatchPassword = false;
  bool _trustEntry = false;
  bool _trustCodeRequested = false;
  String _trustStatus = 'TRUST_PENDING';

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (!_loaded) {
      _loaded = true;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) {
          _send(
            widget.signingMode ? 'appleAuthDeveloperStatus' : 'appleAuthStatus',
          );
        }
      });
    }
  }

  Future<void> _send(String method, [Map<String, dynamic>? args]) async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      final result = await ApplePluginClient.appleAuthentication(method, args);
      if (method.startsWith('appleAuthTrust')) {
        if (mounted) {
          setState(() {
            _trustStatus = result;
            if (method == 'appleAuthTrustRequestCode' &&
                result == 'TRUST_AUTH_TWO_FACTOR_REQUIRED') {
              _trustCodeRequested = true;
            }
          });
        }
      } else if (method == 'appleAuthWatchSignIn' ||
          method == 'appleAuthWatchEnableKeychain' ||
          method.startsWith('appleAuthWatchBuddy')) {
        if (mounted) setState(() => _watchStatus = result);
      } else {
        if (mounted) setState(() => _status = result);
        if (result == 'ANDROID_AUTHENTICATED_WATCH_PENDING' ||
            result == 'DEVELOPER_AUTHENTICATED') {
          if (widget.signingMode) {
            if (mounted &&
                (method == 'appleAuthLogin' ||
                    method == 'appleAuthVerifyCode')) {
              Navigator.of(context).pop(true);
            }
          } else {
            final watch = await ApplePluginClient.appleAuthentication(
              'appleAuthWatchStatus',
            );
            if (mounted) setState(() => _watchStatus = watch);
          }
        }
      }
    } catch (_) {
      if (mounted) {
        setState(() {
          if (method.startsWith('appleAuthTrust')) {
            _trustStatus = 'TRUST_AUTH_FAILED';
          } else if (method == 'appleAuthWatchSignIn' ||
              method == 'appleAuthWatchEnableKeychain' ||
              method.startsWith('appleAuthWatchBuddy')) {
            _watchStatus = 'WATCH_SIGN_IN_FAILED';
          } else {
            _status = 'UNAVAILABLE';
          }
        });
      }
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  void _login() {
    if (_username.text.trim().isEmpty || _password.text.isEmpty) return;
    final args = {'appleId': _username.text.trim(), 'password': _password.text};
    _password.clear();
    _send('appleAuthLogin', args);
  }

  void _verify() {
    if (!RegExp(r'^\d{6}$').hasMatch(_code.text)) return;
    final args = {'verificationCode': _code.text};
    _code.clear();
    _send('appleAuthVerifyCode', args);
  }

  void _signInWatch() {
    _password.clear();
    _code.clear();
    _send('appleAuthWatchBuddyStart');
  }

  void _signInWatchWithPassword() {
    if (_password.text.isEmpty) return;
    final args = {'password': _password.text};
    _password.clear();
    _code.clear();
    _send('appleAuthWatchBuddyStart', args);
  }

  void _verifyWatch() {
    if (!RegExp(r'^\d{6}$').hasMatch(_code.text)) return;
    final args = {'verificationCode': _code.text};
    _code.clear();
    _send('appleAuthWatchBuddyVerifyCode', args);
  }

  void _checkTrust() {
    if (_trustPassword.text.isEmpty) return;
    final args = {'password': _trustPassword.text};
    _trustPassword.clear();
    _trustCode.clear();
    _trustCodeRequested = false;
    _send('appleAuthTrustStart', args);
  }

  void _verifyTrust() {
    if (!RegExp(r'^\d{6}$').hasMatch(_trustCode.text)) return;
    final args = {'verificationCode': _trustCode.text};
    _trustCode.clear();
    _send('appleAuthTrustVerifyCode', args);
  }

  String get _trustMessage {
    if (_trustStatus == 'TRUST_AUTH_TWO_FACTOR_REQUIRED') {
      return 'Enter the six-digit code from your trusted Apple device.';
    }
    if (_trustStatus == 'TRUST_RECOVERY_CHECKED') {
      return 'Apple accepted fresh authorization and recovery information was read. Watch encrypted-data enrollment is still pending; this does not enable Find Items yet.';
    }
    if (_trustStatus.startsWith('TRUST_AUTH_REFUSED_') ||
        _trustStatus.startsWith('TRUST_RECOVERY_REFUSED_')) {
      return 'Apple refused the encrypted-data check ($_trustStatus). Your saved sign-in and Watch account are retained.';
    }
    if (_trustStatus == 'TRUST_AUTH_FAILED' ||
        _trustStatus == 'TRUST_PASSWORD_REQUIRED') {
      return 'Encrypted-data check did not complete. Your saved sign-in and Watch account are retained.';
    }
    return 'Use fresh Apple authorization to check recovery access for encrypted item data. Enter your Apple Account password; device-passcode recovery is a separate step and is not started here.';
  }

  @override
  void dispose() {
    _username.dispose();
    _password.dispose();
    _code.dispose();
    _trustPassword.dispose();
    _trustCode.dispose();
    ApplePluginClient.appleAuthentication(
      widget.signingMode ? 'appleAuthDeveloperCancel' : 'appleAuthCancel',
    ).catchError((_) => 'UNAVAILABLE');
    super.dispose();
  }

  String get _message {
    if (_busy) return 'Working with Apple…';
    if (_status == 'DEVELOPER_AUTHENTICATED') {
      return 'Your Apple Account is shared by app signing and Find My setup. Saved authorization refreshes when needed. Apple may still ask you to verify your sign-in.';
    }
    if (widget.signingMode && _status == 'ACCOUNT_STORAGE_UNAVAILABLE') {
      return 'The saved Apple Account could not be opened. Prepare sign-in again to refresh it.';
    }
    if (_trustEntry && _trustStatus != 'TRUST_PENDING') {
      if (_trustStatus == 'TRUST_AUTH_TWO_FACTOR_REQUIRED') {
        return 'Encrypted-data check needs verification. Enter the code below.';
      }
      if (_trustStatus == 'TRUST_RECOVERY_CHECKED') {
        return 'Encrypted-data check complete. Watch setup for Find Items is still pending.';
      }
      return 'Encrypted-data check did not complete. See Encrypted data below.';
    }
    if (_status.startsWith('APPLE_REFUSED')) {
      return 'Apple refused authentication (${_status.substring('APPLE_REFUSED'.length).replaceFirst('_', '')}).';
    }
    return switch (_status) {
      'ACCOUNT_CONFLICT' =>
        'Previous sign-ins use different Apple Accounts. Sign in to choose one shared account. Existing Watch pairing stays saved.',
      'APPLE_SIGN_IN_REQUIRED' =>
        'Apple needs fresh authorization. Refresh your shared sign-in below.',
      'DEVICE_READY' =>
        'This Android is ready. Enter your Apple Account and password.',
      'DEVELOPER_SIGN_IN_REQUIRED' =>
        'Sign in once for app signing, Find My setup and Watch services.',
      'TWO_FACTOR_REQUIRED' =>
        'Enter the six-digit code shown on your trusted Apple device. You can request a code below.',
      'ANDROID_AUTHENTICATED_WATCH_PENDING' =>
        _watchStatus == 'WATCH_ACCOUNT_SAVED'
            ? 'Android sign-in is saved. Watch accepted and saved your Apple Account. Check encrypted-data access below for Find Items setup.'
            : 'Your Apple Account is saved securely on Android. Complete the separate Watch sign-in below. Find Items still needs verification.',
      'ACCOUNT_STORAGE_UNAVAILABLE' =>
        'The saved Apple Account could not be opened. Remove the saved sign-in before signing in again.',
      'LOCAL_DEVICE_DATA_FAILED' =>
        'Local Apple device authentication could not be prepared. Your Watch pairing is unchanged.',
      'AUTHENTICATION_FAILED' =>
        'Sign-in did not complete. Prepare this Android again before retrying.',
      'AUTH_PROCESS_UNAVAILABLE' =>
        'The authentication process stopped. Your Watch connection runs separately. Prepare again to retry.',
      'EXPIRED' => 'Sign-in session expired. Prepare this Android again.',
      'UNAVAILABLE' || 'TIMEOUT' =>
        'Authentication service unavailable. Check that Bridge is updated.',
      _ => 'Prepare this Android to sign in directly with Apple.',
    };
  }

  Future<void> _importMacAdi() async {
    final result = await ApplePluginClient.request('importMacAdi');
    if (!mounted) return;
    final status = result['status'];
    if (status == 'MAC_ADI_IMPORTED') {
      await _send(
        widget.signingMode ? 'appleAuthDeveloperPrepare' : 'appleAuthPrepare',
      );
    } else if (status == 'MAC_ADI_INVALID') {
      setState(() => _status = 'MAC_ADI_INVALID');
    }
  }

  @override
  Widget build(BuildContext context) {
    final localized = Strings.of(context);
    final verify = _status == 'TWO_FACTOR_REQUIRED';
    final ready = _status == 'DEVICE_READY';
    final signedIn = const {
      'DEVELOPER_AUTHENTICATED',
      'ANDROID_AUTHENTICATED_WATCH_PENDING',
    }.contains(_status);
    final watchVerify = _watchStatus == 'WATCH_BUDDY_TWO_FACTOR_REQUIRED';
    return CupertinoPageScaffold(
      navigationBar: CupertinoNavigationBar(
        middle: Text(Strings.of(context).applePluginAccount),
      ),
      backgroundColor: IosColors.groupedBackground,
      child: SafeArea(
        child: ListView(
          keyboardDismissBehavior: ScrollViewKeyboardDismissBehavior.onDrag,
          padding: const EdgeInsets.symmetric(vertical: 12),
          children: [
            if (!signedIn && !ready && !verify)
              IosListSection(
                children: [
                  IosListTile(
                    title: localized.applePluginImportAdi,
                    subtitle: _status == 'MAC_ADI_INVALID'
                        ? localized.applePluginAdiInvalid
                        : null,
                    onTap: _busy ? null : _importMacAdi,
                  ),
                ],
              ),
            if (!widget.signingMode &&
                const {
                  'WATCH_ACCOUNT_SAVED',
                  'KEYCHAIN_SYNC_ENABLED',
                  'KEYCHAIN_SYNC_UNAVAILABLE',
                  'KEYCHAIN_SYNC_TIMEOUT',
                }.contains(_watchStatus))
              IosListSection(
                children: [
                  IosListTile(
                    title: localized.applePluginEnableKeychain,
                    onTap: _busy
                        ? null
                        : () => _send('appleAuthWatchEnableKeychain'),
                  ),
                ],
              ),

            IosListSection(
              header: 'One Apple Account',
              footer:
                  'Saved securely on this phone for app signing, Find My setup and Watch services. Apple may require verification again. Your Watch pairing is retained.',
              children: [
                Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Text(
                        signedIn
                            ? 'Apple Account saved'
                            : 'Sign in with Apple Account',
                        style: const TextStyle(
                          fontSize: 22,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 12),
                      Text(_message, key: const Key('apple-auth-status')),
                      if (_busy)
                        const Padding(
                          padding: EdgeInsets.all(16),
                          child: CupertinoActivityIndicator(),
                        ),
                      if (!_busy && widget.signingMode && signedIn)
                        CupertinoButton.filled(
                          onPressed: () => Navigator.of(context).pop(true),
                          child: const Text('Use saved sign-in'),
                        ),
                      if (!_busy && !verify && !ready)
                        CupertinoButton(
                          onPressed: () => _send('appleAuthDeveloperPrepare'),
                          child: Text(
                            signedIn
                                ? 'Refresh Apple sign-in'
                                : 'Continue to sign in',
                          ),
                        ),
                    ],
                  ),
                ),
              ],
            ),
            if (ready)
              IosListSection(
                header: 'Sign in',
                footer:
                    'Credentials go directly to Apple. The trusted-device prompt may describe this as a Mac sign-in.',
                children: [
                  Padding(
                    padding: const EdgeInsets.all(12),
                    child: CupertinoTextField(
                      controller: _username,
                      placeholder: Strings.of(context).applePluginAccountLogin,
                      keyboardType: TextInputType.emailAddress,
                      textInputAction: TextInputAction.next,
                      autofillHints: const [AutofillHints.username],
                      autocorrect: false,
                      enabled: !_busy,
                    ),
                  ),
                  Padding(
                    padding: const EdgeInsets.all(12),
                    child: CupertinoTextField(
                      controller: _password,
                      placeholder: Strings.of(context).applePluginPassword,
                      obscureText: true,
                      autofillHints: const [AutofillHints.password],
                      textInputAction: TextInputAction.done,
                      onSubmitted: (_) => _login(),
                      autocorrect: false,
                      enableSuggestions: false,
                      enabled: !_busy,
                    ),
                  ),
                  IosListTile(
                    title: Strings.of(context).applePluginSignIn,
                    icon: CupertinoIcons.person_crop_circle,
                    enabled: !_busy,
                    onTap: _login,
                  ),
                ],
              ),
            if (verify)
              IosListSection(
                header: 'Verify your account',
                children: [
                  Padding(
                    padding: const EdgeInsets.all(12),
                    child: CupertinoTextField(
                      controller: _code,
                      placeholder: Strings.of(
                        context,
                      ).applePluginVerificationCode,
                      keyboardType: TextInputType.number,
                      autofillHints: const [AutofillHints.oneTimeCode],
                      maxLength: 6,
                      enabled: !_busy,
                    ),
                  ),
                  IosListTile(
                    title: Strings.of(context).applePluginVerifyCode,
                    enabled: !_busy,
                    onTap: _verify,
                  ),
                  IosListTile(
                    title: 'Request code on trusted device',
                    enabled: !_busy,
                    onTap: () => _send('appleAuthRequestCode'),
                  ),
                ],
              ),
            if ((!widget.signingMode && signedIn) ||
                verify ||
                (!widget.signingMode &&
                    _status == 'ACCOUNT_STORAGE_UNAVAILABLE'))
              IosListSection(
                header: widget.signingMode
                    ? 'Account actions'
                    : 'Watch and encrypted data',
                children: [
                  Padding(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        if (!widget.signingMode &&
                            signedIn &&
                            _watchStatus != 'WATCH_ACCOUNT_SAVED') ...[
                          const Text(
                            'Sign in on Watch',
                            style: TextStyle(
                              fontSize: 20,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          const SizedBox(height: 12),
                          const Text(
                            'Authorize this Watch with Apple, then save its account over the encrypted paired connection. Enter any verification code here when requested.',
                          ),
                          const SizedBox(height: 16),
                          if (!watchVerify)
                            CupertinoButton.filled(
                              onPressed: _busy ? null : _signInWatch,
                              child: Text(
                                Strings.of(context).applePluginSignInOnWatch,
                              ),
                            ),
                          if (!watchVerify)
                            CupertinoButton(
                              onPressed: _busy
                                  ? null
                                  : () {
                                      _password.clear();
                                      setState(
                                        () => _useWatchPassword =
                                            !_useWatchPassword,
                                      );
                                    },
                              child: Text(
                                _useWatchPassword
                                    ? 'Cancel password entry'
                                    : 'Use password on Watch',
                              ),
                            ),
                          if (_useWatchPassword && !watchVerify) ...[
                            const Text(
                              'Use your regular Apple Account password to authorize this Watch with Apple. Your password is discarded after this attempt.',
                            ),
                            const SizedBox(height: 12),
                            CupertinoTextField(
                              key: const Key('watch-apple-password'),
                              controller: _password,
                              placeholder: Strings.of(
                                context,
                              ).applePluginAccountPassword,
                              obscureText: true,
                              autocorrect: false,
                              enableSuggestions: false,
                              enabled: !_busy,
                            ),
                            CupertinoButton.filled(
                              onPressed: _busy
                                  ? null
                                  : _signInWatchWithPassword,
                              child: const Text('Sign in with password'),
                            ),
                          ],
                          if (watchVerify) ...[
                            const Text(
                              'Enter the six-digit code shown on your trusted Apple device to complete Watch authorization.',
                            ),
                            CupertinoTextField(
                              key: const Key('watch-apple-verification-code'),
                              controller: _code,
                              placeholder: Strings.of(
                                context,
                              ).applePluginVerificationCode,
                              keyboardType: TextInputType.number,
                              maxLength: 6,
                              autocorrect: false,
                              enableSuggestions: false,
                              enabled: !_busy,
                            ),
                            CupertinoButton.filled(
                              onPressed: _busy ? null : _verifyWatch,
                              child: const Text('Verify Watch code'),
                            ),
                            CupertinoButton(
                              onPressed: _busy
                                  ? null
                                  : () =>
                                        _send('appleAuthWatchBuddyRequestCode'),
                              child: const Text('Request Watch code'),
                            ),
                            CupertinoButton(
                              onPressed: _busy
                                  ? null
                                  : () {
                                      _code.clear();
                                      setState(
                                        () => _watchStatus =
                                            'WATCH_ACCOUNT_PENDING',
                                      );
                                      _send('appleAuthCancel');
                                    },
                              child: const Text('Cancel Watch sign-in'),
                            ),
                          ],
                          if (_watchStatus == 'WATCH_CONTEXT_UNAVAILABLE')
                            const Text(
                              'Fresh Watch authentication data could not be read. Watch sign-in has not started.',
                            ),
                          if (_watchStatus == 'WATCH_BUDDY_EXPIRED')
                            const Text(
                              'Watch authorization expired. Start Watch sign-in again.',
                            ),
                          if (_watchStatus.startsWith('WATCH_BUDDY_REFUSED_'))
                            Text(
                              'Apple refused Watch authorization (${_watchStatus.substring('WATCH_BUDDY_REFUSED_'.length)}). Your Android sign-in is still saved.',
                            ),
                          if (_watchStatus == 'WATCH_BUDDY_FAILED')
                            const Text(
                              'Watch authorization did not complete. Your Android sign-in is still saved.',
                            ),
                          if (_watchStatus == 'WATCH_BUDDY_SIGN_IN_FAILED')
                            const Text(
                              'Apple authorization completed, but Watch did not save its account. Your Android sign-in is still saved.',
                            ),
                          if (_watchStatus ==
                                  'WATCH_PASSWORD_SOURCE_UNAVAILABLE' ||
                              _watchStatus == 'WATCH_PASSWORD_REQUIRED')
                            const Text(
                              'Watch password sign-in could not be prepared. Your saved Android sign-in is retained.',
                            ),
                          if (_watchStatus == 'WATCH_NOT_CONNECTED')
                            const Text(
                              'Reconnect Watch, then try Watch sign-in again.',
                            ),
                          if (_watchStatus == 'WATCH_SETUP_TOKEN_UNAVAILABLE' ||
                              _watchStatus == 'WATCH_ANDROID_SIGN_IN_REQUIRED')
                            const Text(
                              'A Watch setup token could not be prepared from the saved Android sign-in. Watch sign-in was not started.',
                            ),
                          if (_watchStatus.startsWith(
                            'WATCH_SETUP_TOKEN_REFUSED_',
                          ))
                            Text(
                              'Apple refused the Watch setup-token request (${_watchStatus.substring('WATCH_SETUP_TOKEN_REFUSED_'.length)}). Watch sign-in was not started. Your saved Android sign-in is retained.',
                            ),
                          if (_watchStatus ==
                              'WATCH_SIGN_IN_FAILED_SETUP_TOKEN')
                            const Text(
                              'Apple issued the setup token, but Watch sign-in did not complete. Android sign-in is still saved.',
                            ),
                          if (_watchStatus ==
                                  'WATCH_ACCOUNT_PREFLIGHT_TIMEOUT' ||
                              _watchStatus == 'WATCH_ACCOUNT_PREFLIGHT_FAILED')
                            const Text(
                              'Watch did not answer its account check. Watch sign-in has not started. Android sign-in is still saved.',
                            ),
                          if (_watchStatus == 'WATCH_SIGN_IN_FAILED' ||
                              _watchStatus == 'WATCH_SIGN_IN_TIMEOUT')
                            const Text(
                              'Watch sign-in did not complete. Android sign-in is still saved.',
                            ),
                        ],
                        if (!widget.signingMode && signedIn) ...[
                          const SizedBox(height: 20),
                          const Text(
                            'Encrypted data',
                            style: TextStyle(
                              fontSize: 20,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          const SizedBox(height: 12),
                          Text(
                            _trustMessage,
                            key: const Key('apple-trust-status'),
                          ),
                          CupertinoButton(
                            onPressed: _busy
                                ? null
                                : () => Navigator.of(context).push(
                                    CupertinoPageRoute<void>(
                                      builder: (_) =>
                                          const FindItemsRecoveryScreen(),
                                    ),
                                  ),
                            child: const Text('Recover Find Items access'),
                          ),
                          if (!_trustEntry)
                            CupertinoButton(
                              onPressed: _busy
                                  ? null
                                  : () => setState(() => _trustEntry = true),
                              child: const Text('Check encrypted-data access'),
                            ),
                          if (_trustEntry &&
                              _trustStatus != 'TRUST_RECOVERY_CHECKED') ...[
                            const SizedBox(height: 12),
                            if (_trustStatus !=
                                'TRUST_AUTH_TWO_FACTOR_REQUIRED') ...[
                              CupertinoTextField(
                                key: const Key('apple-trust-password'),
                                controller: _trustPassword,
                                placeholder: Strings.of(
                                  context,
                                ).applePluginAccountPassword,
                                obscureText: true,
                                autocorrect: false,
                                enableSuggestions: false,
                                enabled: !_busy,
                              ),
                              CupertinoButton.filled(
                                onPressed: _busy ? null : _checkTrust,
                                child: const Text('Authorize and check'),
                              ),
                            ] else ...[
                              CupertinoTextField(
                                key: const Key('apple-trust-code'),
                                controller: _trustCode,
                                placeholder: Strings.of(
                                  context,
                                ).applePluginVerificationCode,
                                keyboardType: TextInputType.number,
                                maxLength: 6,
                                autocorrect: false,
                                enableSuggestions: false,
                                enabled: !_busy,
                              ),
                              CupertinoButton.filled(
                                onPressed: _busy ? null : _verifyTrust,
                                child: const Text('Verify encrypted-data code'),
                              ),
                              CupertinoButton(
                                onPressed: _busy || _trustCodeRequested
                                    ? null
                                    : () => _send('appleAuthTrustRequestCode'),
                                child: const Text(
                                  'Request encrypted-data code',
                                ),
                              ),
                            ],
                            CupertinoButton(
                              onPressed: _busy
                                  ? null
                                  : () {
                                      _trustPassword.clear();
                                      _trustCode.clear();
                                      setState(() => _trustEntry = false);
                                      _send('appleAuthTrustCancel');
                                    },
                              child: const Text('Cancel encrypted-data check'),
                            ),
                          ],
                        ],
                        if (!_busy && verify)
                          CupertinoButton(
                            onPressed: () => _send(
                              widget.signingMode
                                  ? 'appleAuthDeveloperCancel'
                                  : 'appleAuthCancel',
                            ),
                            child: const Text('Cancel sign-in'),
                          ),
                        if (!_busy &&
                            !widget.signingMode &&
                            (signedIn ||
                                _status == 'ACCOUNT_STORAGE_UNAVAILABLE'))
                          CupertinoButton(
                            onPressed: () {
                              _password.clear();
                              _send('appleAuthSignOut');
                            },
                            child: const Text('Remove saved Android sign-in'),
                          ),
                      ],
                    ),
                  ),
                ],
              ),
          ],
        ),
      ),
    );
  }
}
