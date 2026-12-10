import 'dart:async';

import 'package:flutter/cupertino.dart';
import 'package:provider/provider.dart';
import '../../providers/watch_connection_provider.dart';
import '../../widgets/ios_list_section.dart';
import '../../widgets/ios_list_tile.dart';
import '../../services/apple_plugin_client.dart';
import '../../l10n/strings.dart';
import '../../theme/ios_colors.dart';
import 'find_items_recovery_screen.dart';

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
  WatchConnectionProvider? _connection;
  String? _pairId;
  bool? _connected;
  bool _loaded = false;
  bool _busy = false;
  bool _refreshOnConnectionChange = false;
  String _status = 'NOT_PREPARED';
  String _watchStatus = 'CHECKING';
  String? _watchAttempt;
  String? _keychainStatus;
  String? _librarySource;
  String _recoveryStatus = 'CHECKING';

  bool get _signedIn =>
      _status == 'ANDROID_AUTHENTICATED_WATCH_PENDING' ||
      _status == 'DEVELOPER_AUTHENTICATED';

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_loaded) return;
    _loaded = true;
    if (!widget.signingMode) {
      _connection = context.read<WatchConnectionProvider?>();
      _pairId = _connection?.state.pairId;
      _connected = _connection?.state.connected;
      _connection?.addListener(_connectionChanged);
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) {
        unawaited(
          _send(
            widget.signingMode ? 'appleAuthDeveloperStatus' : 'appleAuthStatus',
          ),
        );
      }
    });
  }

  void _connectionChanged() {
    final state = _connection!.state;
    final pairChanged = _pairId != state.pairId;
    if (!pairChanged && _connected == state.connected) return;
    _pairId = state.pairId;
    _connected = state.connected;
    if (pairChanged || !state.connected) {
      setState(() {
        _watchStatus = state.connected ? 'CHECKING' : 'WATCH_NOT_CONNECTED';
        _watchAttempt = null;
        _keychainStatus = null;
      });
    }
    if (ModalRoute.of(context)?.isCurrent == true) {
      if (_busy) {
        _refreshOnConnectionChange = true;
      } else {
        unawaited(_send('appleAuthStatus'));
      }
    }
  }

  Future<void> _loadSetupStatus(bool refresh) async {
    final pair = _pairId;
    final connected = _connected;
    final results = await Future.wait([
      ApplePluginClient.appleAuthentication(
        'appleAuthWatchStatus',
        refresh ? {'refresh': true} : null,
      ),
      if (_signedIn)
        ApplePluginClient.appleAuthentication('appleAuthRecoveryStatus'),
    ]);
    final libraries = await ApplePluginClient.request('appleAuthLibraryStatus');
    if (!mounted || pair != _pairId || connected != _connected) return;
    setState(() {
      _watchStatus = results[0];
      _librarySource = libraries['status'] == 'OK'
          ? (libraries['librarySource'] as String? ?? '')
          : null;
      if (results.length > 1) _recoveryStatus = results[1];
      if (_watchSignedIn ||
          _watchCanRetry && _watchAttempt == 'WATCH_NOT_CONNECTED') {
        _watchAttempt = null;
      }
    });
  }

  Future<void> _send(
    String method, [
    Map<String, dynamic>? args,
    bool refresh = false,
  ]) async {
    if (_busy) return;
    final keychainOperation = method == 'appleAuthWatchEnableKeychain';
    final watchOperation = method.startsWith('appleAuthWatchBuddy');
    final pair = _pairId;
    setState(() => _busy = true);
    try {
      final result = await ApplePluginClient.appleAuthentication(method, args);
      if (!mounted) return;
      if (keychainOperation) {
        if (pair == _pairId) setState(() => _keychainStatus = result);
      } else if (watchOperation) {
        if (pair == _pairId) {
          setState(() {
            if (result == 'WATCH_ACCOUNT_SAVED' ||
                result == 'WATCH_ACCOUNT_SIGNED_IN') {
              _watchStatus = result;
              _watchAttempt = null;
            } else {
              _watchAttempt = result;
            }
          });
        }
      } else {
        setState(() => _status = result);
        if (_signedIn &&
            widget.signingMode &&
            (method == 'appleAuthLogin' || method == 'appleAuthVerifyCode')) {
          Navigator.of(context).pop(true);
        }
      }
      if (!widget.signingMode) await _loadSetupStatus(refresh);
    } catch (_) {
      if (mounted) {
        setState(() {
          if (keychainOperation) {
            _keychainStatus = 'KEYCHAIN_SYNC_UNAVAILABLE';
          } else if (watchOperation) {
            _watchAttempt = 'WATCH_SIGN_IN_FAILED';
          } else {
            _status = 'UNAVAILABLE';
          }
        });
      }
    } finally {
      args?.clear();
      if (mounted) {
        setState(() => _busy = false);
        if (_refreshOnConnectionChange) {
          _refreshOnConnectionChange = false;
          unawaited(_send('appleAuthStatus'));
        }
      }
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

  void _verifyWatch() {
    if (!RegExp(r'^\d{6}$').hasMatch(_code.text)) return;
    final args = {'verificationCode': _code.text};
    _code.clear();
    _send('appleAuthWatchBuddyVerifyCode', args);
  }

  Future<void> _openRecovery() async {
    await Navigator.of(context).push(
      CupertinoPageRoute<void>(builder: (_) => const FindItemsRecoveryScreen()),
    );
    if (mounted) await _send('appleAuthStatus');
  }

  bool get _watchSignedIn =>
      _watchStatus == 'WATCH_ACCOUNT_SAVED' ||
      _watchStatus == 'WATCH_ACCOUNT_SIGNED_IN';
  bool get _watchCanRetry => const {
    'WATCH_ACCOUNT_SIGNED_OUT',
    'WATCH_ACCOUNT_UNKNOWN',
    'WATCH_ACCOUNT_PENDING',
  }.contains(_watchStatus);

  String get _watchMessage {
    if (_watchSignedIn) return 'Signed in on Watch';
    if (_watchStatus == 'CHECKING' ||
        _watchStatus == 'WATCH_SIGN_IN_IN_PROGRESS' ||
        _busy &&
            _watchAttempt == null &&
            _watchStatus == 'WATCH_ACCOUNT_PENDING') {
      return 'Checking Watch account…';
    }
    if (_watchStatus == 'WATCH_NOT_CONNECTED' ||
        _watchAttempt == 'WATCH_NOT_CONNECTED') {
      return 'Connect Watch to check sign-in';
    }
    if (_watchAttempt == 'WATCH_BUDDY_TWO_FACTOR_REQUIRED') {
      return 'Apple verification code required';
    }
    if (_watchAttempt?.startsWith('WATCH_BUDDY_REFUSED_') ?? false) {
      return 'Apple refused Watch sign-in';
    }
    return switch (_watchAttempt ?? _watchStatus) {
      'WATCH_ACCOUNT_PENDING' ||
      'WATCH_ACCOUNT_UNKNOWN' => 'Watch sign-in unknown',
      'WATCH_ACCOUNT_SIGNED_OUT' => 'Signed out on Watch',
      'WATCH_BUDDY_EXPIRED' => 'Watch authorization expired',
      'WATCH_CONTEXT_UNAVAILABLE' => 'Watch authorization unavailable',
      'WATCH_PASSWORD_SOURCE_UNAVAILABLE' ||
      'WATCH_PASSWORD_REQUIRED' ||
      'WATCH_ANDROID_SIGN_IN_REQUIRED' => 'Apple authorization required',
      'UNAVAILABLE' || 'TIMEOUT' => 'Watch account status unavailable',
      _ => 'Watch sign-in did not complete',
    };
  }

  String get _recoveryMessage => switch (_recoveryStatus) {
    'CHECKING' => 'Checking saved recovery…',
    'RECOVERY_DEVICE_REQUIRED' => 'Trusted device passcode required',
    'RECOVERY_APPLE_CODE_REQUIRED' => 'Apple verification code required',
    'RECOVERY_VERIFIED' => 'Recovery verified. Check Watch enrollment.',
    'RECOVERY_REPLY_PENDING' => 'Saved recovery needs verification',
    'RECOVERY_AUTH_REQUIRED' => 'Recovery authorization required',
    'BUSY' => 'Recovery in progress',
    _ => 'Recovery status unavailable',
  };

  @override
  void dispose() {
    _username.dispose();
    _password.dispose();
    _code.dispose();
    _connection?.removeListener(_connectionChanged);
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
        'Your Apple Account is saved securely on Android.',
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
    final signedIn = _signedIn;
    final watchVerify =
        signedIn &&
        !_watchSignedIn &&
        _watchAttempt == 'WATCH_BUDDY_TWO_FACTOR_REQUIRED';
    final watchSaved = _watchStatus == 'WATCH_ACCOUNT_SAVED';
    final canSignInWatch = signedIn && !watchVerify && _watchCanRetry;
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
            if (!signedIn || widget.signingMode)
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
            if (!widget.signingMode)
              IosListSection(
                header: 'Apple Account setup',
                children: [
                  if (_librarySource != null)
                    IosListTile(
                      title: localized.applePluginLibrarySource,
                      subtitle: switch (_librarySource) {
                        'APPLE_MUSIC' => localized.applePluginLibrariesFromAppleMusic,
                        'DOWNLOAD' => localized.applePluginLibrariesDownloaded,
                        _ => localized.applePluginLibrariesUnverified,
                      },
                    ),
                  if (signedIn)
                    const IosListTile(
                      title: 'Android account',
                      subtitle: 'Signed in on Android',
                      trailing: Icon(CupertinoIcons.check_mark),
                    ),
                  IosListTile(
                    title: 'Watch account',
                    subtitle: _watchMessage,
                    trailing: _watchSignedIn
                        ? const Icon(CupertinoIcons.check_mark)
                        : null,
                  ),
                  if (signedIn)
                    IosListTile(
                      title: 'Find Items',
                      subtitle: _recoveryMessage,
                      enabled: !_busy,
                      onTap: _openRecovery,
                    ),
                  if (canSignInWatch)
                    IosListTile(
                      title: _watchAttempt == null
                          ? localized.applePluginSignInOnWatch
                          : 'Retry Watch sign-in',
                      enabled: !_busy,
                      onTap: _signInWatch,
                    ),
                  if (watchVerify) ...[
                    Padding(
                      padding: const EdgeInsets.all(12),
                      child: CupertinoTextField(
                        key: const Key('watch-apple-verification-code'),
                        controller: _code,
                        placeholder: localized.applePluginVerificationCode,
                        keyboardType: TextInputType.number,
                        autofillHints: const [AutofillHints.oneTimeCode],
                        maxLength: 6,
                        autocorrect: false,
                        enableSuggestions: false,
                        enabled: !_busy,
                      ),
                    ),
                    IosListTile(
                      title: 'Verify Watch code',
                      enabled: !_busy,
                      onTap: _verifyWatch,
                    ),
                    IosListTile(
                      title: 'Request Watch code',
                      enabled: !_busy,
                      onTap: () => _send('appleAuthWatchBuddyRequestCode'),
                    ),
                    IosListTile(
                      title: 'Cancel Watch sign-in',
                      enabled: !_busy,
                      onTap: () {
                        _code.clear();
                        setState(() => _watchAttempt = null);
                        _send('appleAuthCancel');
                      },
                    ),
                  ],
                  if (signedIn && watchSaved)
                    IosListTile(
                      title: localized.applePluginEnableKeychain,
                      subtitle: switch (_keychainStatus) {
                        null => null,
                        'KEYCHAIN_SYNC_ENABLED' => 'Keychain enabled',
                        _ => 'Keychain setup did not complete',
                      },
                      enabled: !_busy,
                      onTap: () => _send('appleAuthWatchEnableKeychain'),
                    ),
                  IosListTile(
                    title: 'Refresh setup status',
                    enabled: !_busy,
                    onTap: () => _send('appleAuthStatus', null, true),
                  ),
                ],
              ),
            if (verify ||
                (!widget.signingMode &&
                    (signedIn || _status == 'ACCOUNT_STORAGE_UNAVAILABLE')))
              IosListSection(
                children: [
                  if (!widget.signingMode && signedIn)
                    IosListTile(
                      title: 'Refresh Android sign-in',
                      enabled: !_busy,
                      onTap: () => _send('appleAuthDeveloperPrepare'),
                    ),
                  if (verify)
                    IosListTile(
                      title: 'Cancel sign-in',
                      enabled: !_busy,
                      onTap: () => _send(
                        widget.signingMode
                            ? 'appleAuthDeveloperCancel'
                            : 'appleAuthCancel',
                      ),
                    ),
                  if (!widget.signingMode &&
                      (signedIn || _status == 'ACCOUNT_STORAGE_UNAVAILABLE'))
                    IosListTile(
                      title: 'Remove saved Android sign-in',
                      enabled: !_busy,
                      onTap: () {
                        _password.clear();
                        _send('appleAuthSignOut');
                      },
                    ),
                ],
              ),
          ],
        ),
      ),
    );
  }
}
