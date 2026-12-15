import 'dart:async';
import 'dart:math';

import 'package:flutter/foundation.dart';

import 'ports.dart';
import 'firmware_checks.dart';
import 'claimed_update.dart';
import 'bench_session.dart';
import 'bench_identity_key.dart';
import 'factory_credential_lookup.dart';
import 'factory_enrollment.dart';
import 'provisioning.dart';
import 'registry.dart';

enum Access { signedOut, sendingLink, awaitingLink, signingIn, denied, ready }

String newRequestId() {
  final random = Random.secure();
  final bytes = List<int>.generate(16, (_) => random.nextInt(256));
  bytes[6] = (bytes[6] & 15) | 64;
  bytes[8] = (bytes[8] & 63) | 128;
  final s = bytes.map((v) => v.toRadixString(16).padLeft(2, '0')).join();
  return '${s.substring(0, 8)}-${s.substring(8, 12)}-${s.substring(12, 16)}-${s.substring(16, 20)}-${s.substring(20)}';
}

final class WorkshopController extends ChangeNotifier {
  WorkshopController(
    this.gateway,
    this.runner,
    this.journal, {
    this.provisioner,
    this.benchFactory,
    this.claimedUpdateFactory,
    this.supportsClaimedLinkUpdate = false,
    this.useFirmwareCatalogue = false,
    this.readFirmwareProof,
    this.firmwareChecks,
    this.firmwareRoot = '',
    this.firmwarePython = '',
    this.firmwareFonts = '',
    String Function()? idFactory,
    DateTime Function()? now,
  }) : _idFactory = idFactory ?? newRequestId,
       _now = now ?? DateTime.now;
  final ProvisioningRunner? provisioner;
  bool get supportsFirstSetup =>
      provisioner is FactoryStorageRunner && gateway is FactoryStorageGateway;

  Future<void> prepareFirstSetup(
    DeviceRecord device,
    ArticleRevision article,
    UsbTarget target,
    FirmwareBuild build,
    Future<bool> Function() confirm, {
    bool reports = false,
  }) => action(() async {
    final account = gateway.accountId!;
    final epoch = _epoch;
    _cancelProvisioning = false;
    if (reports) verifiedReportStorage = null;
    final runner = provisioner;
    final operator = gateway;
    if (runner is! FactoryStorageRunner ||
        operator is! FactoryStorageGateway ||
        target.mode != 'app' ||
        target.hardware != device.hardwareUid ||
        device.ownerId != null ||
        device.state != 'provisioned' ||
        !device.serial.startsWith('D') ||
        build.role != article.role ||
        article.id != device.revisionId) {
      throw const ProvisioningFailure(
        'Choose the matching provisioned development device, USB target and firmware.',
      );
    }
    _stage(
      reports
          ? 'Checking the device and its report storage…'
          : 'Checking the device and its first-setup storage…',
    );
    final key = await IdentityKeyLookup(gateway).find(device, article);
    _provisionCheckpoint(epoch);
    final attempt = _idFactory();
    String? activationId, originalBoot;
    final result = await (runner as FactoryStorageRunner).initializeFirstSetup(
      account,
      {
        'serial': device.serial,
        'device_id': device.id,
        'article_id': article.articleId,
        'article_revision_id': article.id,
        'role': article.role,
        'hardware': target.hardware,
        'public_key': key,
        'source': build.source,
        'artifact': build.artifact,
      },
      attempt,
      (review) async {
        _provisionCheckpoint(epoch);
        final token = review['review_token'], signed = review['review'];
        if (token is! String ||
            !hexId(token, 64) ||
            signed is! String ||
            !hexId(signed, 596)) {
          throw const ProvisioningFailure(
            'The first-setup review did not verify.',
          );
        }
        if (reports) {
          final id = review['activation_id'], boot = review['boot'];
          final state = review['state'];
          if (id is! String ||
              !hexId(id, 64) ||
              boot is! String ||
              !hexId(boot, 32) ||
              state is! int ||
              state < 1 ||
              state > 3) {
            throw const ProvisioningFailure(
              'Report storage review did not verify.',
            );
          }
          activationId = id;
          originalBoot = boot;
        }
        if (!await confirm()) return {'confirm': false, 'review_token': token};
        _provisionCheckpoint(epoch);
        if (reports && review['state'] == 3) {
          _stage('Checking the existing report storage after restart…');
          return {'confirm': true, 'review_token': token};
        }
        _stage('Authorizing empty storage and checking after restart…');
        final release = await (operator as FactoryStorageGateway)
            .releaseFirstSetup(device.id, signed, reports: reports);
        _provisionCheckpoint(epoch);
        return {'confirm': true, 'review_token': token, 'release': release};
      },
      reports: reports,
    );
    _provisionCheckpoint(epoch);
    if (result['attempt_id'] != attempt) {
      throw const ProvisioningFailure(
        'The first-setup result did not match this attempt.',
      );
    }
    if (result['cancelled'] == true && result['passed'] == false) {
      _stage(
        reports
            ? 'Report storage activation cancelled.'
            : 'First-setup preparation cancelled.',
      );
      return;
    }
    final restart = result['restart'];
    if (reports) {
      final readback = restart is Json ? restart['activation'] : null;
      if (result['passed'] != true ||
          activationId == null ||
          originalBoot == null ||
          readback is! Json ||
          readback['state'] != 3 ||
          readback['activation_id'] != activationId ||
          readback['boot'] is! String ||
          !hexId(readback['boot'] as String, 32) ||
          originalBoot == readback['boot']) {
        throw const ProvisioningFailure(
          'Report storage did not verify after restart.',
        );
      }
      verifiedReportStorage = (
        deviceId: device.id,
        source: build.source,
        hardware: target.hardware,
      );
      _stage('Report storage verified after restart.');
      return;
    }
    if (result['passed'] != true ||
        restart is! Json ||
        restart['startup'] is! Json ||
        restart['startup']['peer'] != 4 ||
        restart['startup']['journal'] != 4) {
      throw const ProvisioningFailure(
        'First-setup storage did not verify after restart.',
      );
    }
    _stage('First-setup storage verified after restart.');
  }, refreshRegistry: false);
  final FirmwareChecks? firmwareChecks;
  final String firmwareRoot;
  final String firmwarePython;
  final String firmwareFonts;
  final BenchSession Function(String account)? benchFactory;
  final ClaimedUpdateSession Function(
    String,
    DeviceRecord,
    ArticleRevision,
    bool Function(),
  )?
  claimedUpdateFactory;
  final bool supportsClaimedLinkUpdate;
  final bool useFirmwareCatalogue;
  final Future<Json> Function(String account, Json selection)?
  readFirmwareProof;
  BenchSession? bench;

  Future<void> enterBench() => action(() async {
    final session = bench ??= benchFactory!(gateway.accountId!);
    session.onChanged = _changed;
    _checkBenchAccount(session);
    await session.refresh();
    _checkBenchAccount(session);
  }, refreshRegistry: false);

  bool canReviewDevelopmentCore(DeviceRecord device, ArticleRevision article) =>
      benchFactory != null &&
      gateway is FactoryGateway &&
      article.role == 'Core' &&
      article.id == device.revisionId &&
      device.state == 'provisioned' &&
      RegExp(r'^D[0-9]{12}$').hasMatch(device.serial) &&
      hexId(device.hardwareUid ?? '', 16);

  bool canReworkDevelopmentDevice(
    DeviceRecord device,
    ArticleRevision article,
  ) =>
      gateway is FactoryCoreReworkGateway &&
      ((article.role == 'Core' && provisioner is FactoryCoreReworkRunner) ||
          (article.role == 'Link' && provisioner is FactoryLinkReworkRunner)) &&
      device.revisionId == article.id &&
      device.ownerId != null &&
      {'provisioned', 'rework_pending'}.contains(device.state) &&
      RegExp(r'^D[0-9]{12}$').hasMatch(device.serial) &&
      device.serial != 'D000000000000' &&
      hexId(device.hardwareUid ?? '', 16);

  bool canReviewLinkRework(DeviceRecord device, ArticleRevision article) =>
      gateway is FactoryGateway &&
      provisioner is LinkReworkReviewRunner &&
      article.role == 'Link' &&
      article.id == device.revisionId &&
      device.state == 'provisioned' &&
      device.ownerId != null &&
      RegExp(r'^D[0-9]{12}$').hasMatch(device.serial) &&
      device.serial != 'D000000000000' &&
      hexId(device.hardwareUid ?? '', 16);

  Future<({int generation, List<String> pageDigests})?> reviewLinkRework(
    DeviceRecord device,
    ArticleRevision article,
    UsbTarget target,
    FirmwareBuild build,
  ) async {
    ({int generation, List<String> pageDigests})? result;
    await action(() async {
      if (!canReviewLinkRework(device, article) ||
          target.mode != 'app' ||
          target.hardware != device.hardwareUid ||
          build.role != 'Link') {
        throw const ProvisioningFailure(
          'Select the claimed development LINK, its matching USB device and installed firmware.',
        );
      }
      final epoch = _epoch;
      final account = gateway.accountId!;
      _cancelProvisioning = false;
      await gateway.authorizeOperator();
      _provisionCheckpoint(epoch);
      final key = await IdentityKeyLookup(gateway).find(device, article);
      _provisionCheckpoint(epoch);
      final proof = await (provisioner as LinkReworkReviewRunner)
          .reviewLinkRework(account, {
            'serial': device.serial,
            'device_id': device.id,
            'article_id': article.articleId,
            'article_revision_id': article.id,
            'hardware': target.hardware,
            'role': 'Link',
            'public_key': key,
            'source': build.source,
            'artifact': build.artifact,
          });
      _provisionCheckpoint(epoch);
      final nextGeneration = proof['next_ownership_generation'];
      final epochPages = proof['epoch_pages'];
      if (proof['serial'] != device.serial ||
          proof['source'] != build.source ||
          proof['review'] is! String ||
          !hexId(proof['review'] as String, 596) ||
          nextGeneration is! int ||
          nextGeneration < 2 ||
          nextGeneration > 0xffffffff ||
          (epochPages != null &&
              (nextGeneration != 2 ||
                  epochPages is! List ||
                  epochPages.length != 2 ||
                  epochPages.any(
                    (page) => page is! String || !hexId(page, 64),
                  )))) {
        throw const ProvisioningFailure(
          'The signed LINK reset review did not match the selected device.',
        );
      }
      result = (
        generation: nextGeneration,
        pageDigests: epochPages == null
            ? const []
            : List<String>.from(epochPages as List),
      );
      message = 'Signed LINK reset review verified.';
    }, refreshRegistry: false);
    return result;
  }

  // The pinned USB runner stops waiting at 25 seconds. Keep time to send a
  // cancellation and reserve time for the factory service after approval.
  static const coreReworkApprovalWindow = Duration(seconds: 20);

  Future<void> reworkDevelopmentDevice(
    DeviceRecord device,
    ArticleRevision article,
    UsbTarget target,
    FirmwareBuild build,
    Future<bool> Function(Json review) confirm, {
    bool verifyOnly = false,
  }) => action(() async {
    final link = article.role == 'Link';
    final role = article.role.toUpperCase();
    final legacyFixture = link ? 'D000000000001' : 'D000000000002';
    String requestAction(String operation) => operation.replaceFirst(
      '_core_rework',
      link ? '_link_rework' : '_core_rework',
    );
    if (!canReworkDevelopmentDevice(device, article) ||
        target.mode != 'app' ||
        target.hardware != device.hardwareUid ||
        build.role != article.role ||
        (verifyOnly && device.state != 'rework_pending')) {
      throw ProvisioningFailure(
        'Select the claimed development $role, its matching USB device and $role firmware.',
      );
    }
    final operator = gateway as FactoryCoreReworkGateway;
    final run = link
        ? (provisioner as FactoryLinkReworkRunner).runLinkRework
        : (provisioner as FactoryCoreReworkRunner).runCoreRework;
    final account = gateway.accountId!;
    final epoch = _epoch;
    _cancelProvisioning = false;
    final pending = device.state == 'rework_pending';
    String requestId = _idFactory();
    String? challenge;
    var legacyRecoveryEligible = false;
    var released = false;
    var held = pending;
    _stage('Checking the $role rework operation…');
    if (pending) {
      final state = await operator.coreReworkRequest({
        'action': requestAction('active_core_rework'),
        'device_id': device.id,
      });
      final active = state['active'];
      if (active is! Json ||
          !factoryUuid(active['request_id']) ||
          active['source'] != build.source ||
          active['verified'] is! bool ||
          active['released'] is! bool) {
        throw const ProvisioningFailure(
          'Choose the firmware recorded for this rework.',
        );
      }
      requestId = active['request_id'];
      released = active['released'] == true;
      if (active['verified'] == true) {
        _provisionCheckpoint(epoch);
        await _finishDevelopmentRework(
          operator,
          requestId,
          epoch,
          article.role,
        );
        return;
      }
    }
    if (!pending ||
        (!verifyOnly && !released && device.serial == legacyFixture)) {
      _provisionCheckpoint(epoch);
      // Preparing the same held request is an actor-bound registry read.
      // The factory service recalculates eligibility from its release history.
      final prepared = await operator.coreReworkRequest({
        'action': requestAction('prepare_core_rework'),
        'device_id': device.id,
        'request_id': requestId,
        'source': build.source,
      });
      final value = prepared['challenge'];
      if (value is! String || !hexId(value, 64)) {
        throw ProvisioningFailure(
          'The registry did not provide a $role review challenge.',
        );
      }
      if (!pending) challenge = value;
      legacyRecoveryEligible = prepared['legacy_recovery_eligible'] == true;
    }
    _provisionCheckpoint(epoch);
    final key = await IdentityKeyLookup(gateway)
        .find(device, article, reworkPending: pending);
    _provisionCheckpoint(epoch);
    final attempt = _idFactory();
    _stage(
      verifyOnly
          ? 'Verifying $role after restart…'
          : 'Reading the selected $role and setup storage…',
    );
    final result = await run(
      account,
      {
        'selection': {
          'serial': device.serial,
          'device_id': device.id,
          'article_id': article.articleId,
          'article_revision_id': article.id,
          'role': article.role,
          'hardware': target.hardware,
          'public_key': key,
          'source': build.source,
          'artifact': build.artifact,
        },
        'attempt_id': attempt,
        'rework_id': requestId,
        'challenge': challenge,
        'verify': verifyOnly,
      },
      verifyOnly
          ? null
          : (review) async {
              _provisionCheckpoint(epoch);
              final token = review['review_token'], signed = review['review'];
              final storage = review['storage_sha256'],
                  generation = review['ownership_epoch'];
              final recovery = review['phase'] == 4;
              final epochPages = review['epoch_pages'];
              if (token is! String ||
                  !hexId(token, 64) ||
                  signed is! String ||
                  !hexId(signed, 596) ||
                  storage is! String ||
                  !hexId(storage, 64) ||
                  generation is! int ||
                  generation < 2 ||
                  generation > 0xffffffff) {
                throw ProvisioningFailure(
                  'The signed $role rework review did not verify.',
                );
              }
              if (recovery && released) {
                throw ProvisioningFailure(
                  'A reset release is already recorded for this $role. Keep the held operation for factory review.',
                );
              }
              if (recovery &&
                  (!legacyRecoveryEligible ||
                      device.serial != legacyFixture ||
                      generation != 2 ||
                      epochPages is! List ||
                      epochPages.length != 2 ||
                      !epochPages.every(
                        (page) => page is String && hexId(page, 64),
                      ))) {
                throw ProvisioningFailure(
                  'The registry or page evidence does not permit first-time ${link ? 'D001' : 'D002'} recovery.',
                );
              }
              // A pending hold without a release is still an initial review.
              // Once released, only an exact device resume can authorize work.
              if (!recovery &&
                  (review['phase'] != (released ? 2 : 1) ||
                      epochPages != null)) {
                throw ProvisioningFailure(
                  'The $role reset stage differs from the registry. Verify the device before continuing.',
                );
              }
              final cancellation = {'confirm': false, 'review_token': token};
              final expired = Completer<Json>();
              final timer = Timer(
                coreReworkApprovalWindow,
                () => expired.complete(cancellation),
              );
              Future<Json> authorize() async {
                if (!await confirm(review) || expired.isCompleted) {
                  return cancellation;
                }
                _provisionCheckpoint(epoch);
                if (!held) {
                  final identity = review['identity_proof'];
                  if (identity is! Json) {
                    throw ProvisioningFailure(
                      'A fresh $role identity proof is required.',
                    );
                  }
                  final hold = await operator.coreReworkRequest({
                    'action': requestAction('hold_core_rework'),
                    'request_id': requestId,
                    'proof': identity,
                  });
                  if (hold['state'] != 'rework_pending') {
                    throw ProvisioningFailure(
                      'The registry did not hold the reviewed $role.',
                    );
                  }
                  held = true;
                }
                if (expired.isCompleted) return cancellation;
                _provisionCheckpoint(epoch);
                _stage(
                  'Authorizing the reset and checking the $role after restart…',
                );
                final authorization = await operator.coreReworkRequest({
                  'action': requestAction('release_core_rework'),
                  'request_id': requestId,
                  'review': signed,
                  if (recovery) 'epoch_pages': epochPages,
                });
                final release = authorization['release'];
                if (release is! String || !hexId(release, 274)) {
                  throw const ProvisioningFailure(
                    'The signed reset release did not verify.',
                  );
                }
                _provisionCheckpoint(epoch);
                return {
                  'confirm': true,
                  'review_token': token,
                  'release': release,
                };
              }

              try {
                return await Future.any([authorize(), expired.future]);
              } finally {
                timer.cancel();
              }
            },
    );
    _provisionCheckpoint(epoch);
    if (result['attempt_id'] != attempt || result['rework_id'] != requestId) {
      throw ProvisioningFailure(
        'The $role result did not match the selected rework.',
      );
    }
    if (result['cancelled'] == true && result['passed'] == false) {
      message = '$role rework cancelled. The attempt has been retained.';
      return;
    }
    final restart = result['restart'];
    final proof = restart is Json ? restart['review'] : null;
    if (result['passed'] != true || proof is! String || !hexId(proof, 596)) {
      throw ProvisioningFailure(
        'Restart verification is pending. Reopen this $role to continue.',
      );
    }
    final checked = await operator.coreReworkRequest({
      'action': requestAction('verify_core_rework_restart'),
      'request_id': requestId,
      'review': proof,
    });
    if (checked['state'] != 'restart_verified') {
      throw ProvisioningFailure(
        'The registry could not verify the $role restart proof.',
      );
    }
    await _finishDevelopmentRework(operator, requestId, epoch, article.role);
  });

  Future<void> _finishDevelopmentRework(
    FactoryCoreReworkGateway operator,
    String requestId,
    int epoch,
    String role,
  ) async {
    _provisionCheckpoint(epoch);
    final finished = await operator.coreReworkRequest({
      'action': role == 'Link' ? 'finish_link_rework' : 'finish_core_rework',
      'request_id': requestId,
    });
    _provisionCheckpoint(epoch);
    if (finished['state'] != 'provisioned') {
      throw ProvisioningFailure(
        '${role.toUpperCase()} storage verified. Registry confirmation is pending.',
      );
    }
    message =
        '${role.toUpperCase()} rework verified. The device is unclaimed and a fresh claim QR is available.';
  }

  Future<bool> openDevelopmentCoreReview(
    DeviceRecord device,
    ArticleRevision article,
  ) async {
    var opened = false;
    await action(() async {
      if (!canReviewDevelopmentCore(device, article)) {
        throw const ProvisioningFailure(
          'Select a provisioned development CORE to review.',
        );
      }
      final account = gateway.accountId!;
      final session = bench ??= benchFactory!(account);
      session.onChanged = _changed;
      _checkBenchAccount(session);
      await session.refresh();
      _checkBenchAccount(session);
      if (session.active || session.pending != null) {
        throw const ProvisioningFailure(
          'Finish the current Test bench attempt before opening this review.',
        );
      }
      final guide = session.peerInspectionDefinition;
      if (guide == null || !guide.builds.any((build) => build.role == 'Core')) {
        throw const ProvisioningFailure(
          'A qualified CORE storage inspection is unavailable in this Workshop setup.',
        );
      }
      await gateway.authorizeOperator();
      _checkBenchAccount(session);
      try {
        final key = await IdentityKeyLookup(gateway).find(device, article);
        _checkBenchAccount(session);
        await FactoryCredentialLookup(gateway as FactoryGateway)
            .find(device, article, key);
      } on FormatException {
        throw const ProvisioningFailure(
          'The registry could not verify this CORE’s development factory identity.',
        );
      }
      _checkBenchAccount(session);
      session.selectDefinition(guide);
      opened = true;
    }, refreshRegistry: false);
    return opened;
  }

  Future<void> benchAction(
    Future<void> Function(BenchSession) work,
  ) => action(() async {
    final session = bench!;
    session.onChanged = _changed;
    _checkBenchAccount(session);
    try {
      await session.perform(() => work(session));
    } on OperatorDenied {
      rethrow;
    } on SessionExpired {
      rethrow;
    } catch (error) {
      throw ProvisioningFailure(
        'Bench action stopped. ${error is ProvisioningFailure ? error.message : error}',
      );
    }
    _checkBenchAccount(session);
  }, refreshRegistry: false);

  void _checkBenchAccount(BenchSession session) {
    if (!identical(bench, session) || session.account != gateway.accountId) {
      throw SessionExpired();
    }
  }

  Future<void> cancelBench() async {
    final session = bench;
    try {
      await session?.stop('Operator cancelled');
    } catch (error) {
      if (identical(bench, session)) {
        message = 'Local evidence save failed. $error';
      }
    }
    _changed();
  }

  Future<void> confirmBenchInstallation(bool accepted) async {
    final session = bench;
    if (session == null) return;
    try {
      _checkBenchAccount(session);
      await session.respondInstallation(accepted);
    } catch (error) {
      message = 'Installation confirmation stopped. $error';
    }
    _changed();
  }

  Future<void> _leaveBench() async {
    final session = bench;
    bench = null;
    try {
      await firmwareChecks?.cancel();
    } finally {
      await session?.stop('Operator session ended');
    }
  }

  final WorkshopGateway gateway;
  final BenchRunner runner;
  final EvidenceStore journal;
  final String Function() _idFactory;
  final DateTime Function() _now;
  Access access = Access.signedOut;
  Registry? registry;
  String? message;
  bool busy = false;
  Json? readback;
  String? readbackDeviceId;
  bool readbackSaved = false;
  int pendingEvidence = 0;
  UsbInventory? usbInventory;
  ({String deviceId, String hardware, String source, String? version})?
  installedFirmware;
  String? provisioningStage;
  String? provisioningDeviceId;
  ({String deviceId, String source, String hardware})? verifiedReportStorage;
  ProvisioningOutcome? provisioningOutcome;
  bool _cancelProvisioning = false;
  bool get provisioningAvailable =>
      provisioner != null && gateway is ProvisioningGateway;
  int _epoch = 0;
  bool _disposed = false;
  Completer<void>? _signingIn;
  String? _requestedEmail;
  Uri? _queuedLink;
  Future<void>? _closing;
  Future<void> get closed => _closing ?? Future<void>.value();

  Future<void> _closeResources() async {
    try {
      try {
        try {
          await _leaveBench();
        } finally {
          await provisioner?.cancel();
        }
      } finally {
        await runner.cancel();
      }
    } finally {
      await gateway.dispose();
    }
  }

  void _changed() {
    if (!_disposed) notifyListeners();
  }

  Future<void> requestLink(String email) async {
    if (busy || access == Access.ready) return;
    final address = email.trim().toLowerCase();
    if (address.length > 254 ||
        !RegExp(r'^[^\s@]+@[^\s@]+\.[^\s@]+$').hasMatch(address)) {
      message = 'Enter your Octatrace account email.';
      _changed();
      return;
    }
    final epoch = ++_epoch;
    final sending = _signingIn = Completer<void>();
    _requestedEmail = null;
    _queuedLink = null;
    registry = null;
    usbInventory = null;
    installedFirmware = null;
    provisioningStage = null;
    provisioningDeviceId = null;
    verifiedReportStorage = null;
    provisioningOutcome = null;
    readback = null;
    readbackDeviceId = null;
    readbackSaved = false;
    pendingEvidence = 0;
    access = Access.sendingLink;
    busy = true;
    message = null;
    _changed();
    try {
      await gateway.requestLink(address);
      if (epoch != _epoch) return;
      _requestedEmail = address;
      access = Access.awaitingLink;
      message = 'Check your email. Open the newest sign-in link on this Mac. Keep Workshop open; links expire and work once.';
    } catch (_) {
      if (epoch != _epoch) return;
      access = Access.signedOut;
      message = 'Could not send the sign-in link. Check your email and connection, then try again shortly.';
    } finally {
      sending.complete();
      if (identical(_signingIn, sending)) _signingIn = null;
      if (epoch == _epoch) {
        busy = false;
        _changed();
        final queued = _queuedLink;
        _queuedLink = null;
        if (queued != null && access == Access.awaitingLink) {
          unawaited(acceptLink(queued));
        }
      }
    }
  }

  void linkDeliveryFailed() {
    if (access == Access.ready) return;
    message = 'The sign-in link could not open. Request a new link and keep Workshop open.';
    _changed();
  }

  Future<void> acceptLink(Uri uri) async {
    if (uri.scheme != 'com.octatrace.workshop' ||
        uri.host != 'login-callback' ||
        uri.userInfo.isNotEmpty ||
        uri.hasPort ||
        (uri.path.isNotEmpty && uri.path != '/')) {
      return;
    }
    if (access == Access.ready || access == Access.signingIn) return;
    if (access == Access.sendingLink) {
      _queuedLink = uri;
      return;
    }
    final codes = uri.queryParametersAll['code'];
    if (access != Access.awaitingLink ||
        _requestedEmail == null ||
        uri.hasFragment ||
        uri.queryParameters.containsKey('error') ||
        codes?.length != 1 ||
        codes!.single.trim().isEmpty) {
      linkDeliveryFailed();
      return;
    }
    await _completeSignIn(codes.single);
  }

  Future<void> _completeSignIn(String code) async {
    if (busy) return;
    final epoch = ++_epoch;
    final signingIn = _signingIn = Completer<void>();
    busy = true;
    access = Access.signingIn;
    message = null;
    registry = null;
    _changed();
    try {
      await gateway.exchangeLink(code);
      if (gateway.accountEmail?.toLowerCase() != _requestedEmail) {
        throw SessionExpired();
      }
      if (epoch != _epoch) return;
      await gateway.authorizeOperator();
      if (epoch != _epoch) return;
      final data = await gateway.load();
      if (epoch != _epoch) return;
      final pending = await journal.pending(gateway.accountId!);
      if (epoch != _epoch) return;
      registry = data;
      access = Access.ready;
      pendingEvidence = pending.length;
    } catch (error) {
      if (epoch != _epoch) return;
      access = error is OperatorDenied ? Access.denied : Access.signedOut;
      message = error is OperatorDenied
          ? 'This account does not have Workshop operator access.'
          : 'Sign-in failed or this link expired. Request a new link; check your connection and database setup.';
      try {
        await gateway.signOut();
      } catch (_) {
        /* Access is already closed. */
      }
    } finally {
      signingIn.complete();
      if (identical(_signingIn, signingIn)) _signingIn = null;
      if (epoch == _epoch) {
        busy = false;
        _changed();
      }
    }
  }

  Future<void> action(
    Future<void> Function() operation, {
    Future<void> Function()? afterRefresh,
    void Function(Object)? onError,
    bool refreshRegistry = true,
  }) async {
    if (busy || access != Access.ready) return;
    final epoch = _epoch;
    busy = true;
    message = null;
    _changed();
    try {
      await operation();
      if (epoch != _epoch) return;
      final data = refreshRegistry ? await gateway.load() : registry;
      if (epoch == _epoch) {
        registry = data;
        if (afterRefresh != null) await afterRefresh();
      }
    } catch (error) {
      if (epoch != _epoch) return;
      onError?.call(error);
      if (error is OperatorDenied || error is SessionExpired) {
        registry = null;
        readback = null;
        access = Access.denied;
        await _leaveBench();
        message = 'Operator access is no longer available. Sign in again.';
      } else if (error is BenchCancelled) {
        message = 'Provisioning stopped. Keep this reservation; committed identity and saved evidence are retained for retry.';
      } else if (error is ProvisioningFailure) {
        message = error.message;
      } else {
        message = 'Operation could not be completed. Your existing records are retained; retry when ready.';
      }
    } finally {
      if (epoch == _epoch) {
        busy = false;
        provisioningStage = null;
        _changed();
      }
    }
  }

  Future<void> refresh() => action(() async {});

  Future<String?> reserve(String revision, String serialClass) async {
    final parameters = '$revision\n$serialClass';
    final epoch = _epoch;
    final account = gateway.accountId;
    if (account == null) return null;
    String? requestId, reservedId;
    await action(
      () async {
        requestId = await journal.reservation(account, parameters, _idFactory);
        if (epoch != _epoch) return;
        reservedId = await gateway.reserve(
          requestId: requestId!,
          revisionId: revision,
          serialClass: serialClass,
        );
      },
      afterRefresh: () =>
          journal.acknowledgeReservation(account, parameters, requestId!),
    );
    return epoch == _epoch && message == null ? reservedId : null;
  }

  Future<void> verify(
    DeviceRecord device,
    ArticleRevision article,
    String port,
    String build, {
    String command = 'identity',
  }) async {
    final epoch = _epoch;
    final account = gateway.accountId;
    if (account == null) return;
    await action(() async {
      readback = null;
      readbackDeviceId = null;
      readbackSaved = false;
      if (device.state == 'provisioned' &&
          (command == 'identity' || command == 'check')) {
        throw const ProvisioningFailure(
          'Provisioned identity requires the P1 runner.',
        );
      }
      Json result;
      try {
        result = await runner.run(
          port: port,
          role: article.role,
          build: build,
          command: command,
        );
      } catch (error) {
        result = {
          'adapter_outcome': error is BenchCancelled ? 'cancelled' : 'failed',
          'failure_kind': error.runtimeType.toString(),
          'command': command,
          'scope': 'No successful physical result established',
        };
      }
      final id = _idFactory();
      await journal.save(account, {
        'id': id,
        'device_id': device.id,
        'observed_at': _now().toUtc().toIso8601String(),
        'report': result,
      });
      if (epoch != _epoch) return;
      readback = result;
      readbackDeviceId = device.id;
      _changed();
      pendingEvidence = (await journal.pending(account)).length;
      if (epoch != _epoch) return;
      await gateway.recordDiagnostic(
        requestId: id,
        deviceId: device.id,
        report: result,
      );
      await journal.synced(account, id);
      if (epoch == _epoch) {
        readbackSaved = true;
        pendingEvidence = (await journal.pending(account)).length;
        if (result['adapter_outcome'] != null) {
          message =
              'USB action ${result['adapter_outcome']}. Its diagnostic is saved; check the connection and expected build before retrying.';
        }
      }
    });
  }

  Future<void> discoverUsb({DeviceRecord? device, ArticleRevision? article}) =>
      action(() async {
        final epoch = _epoch;
        final account = gateway.accountId!;
        installedFirmware = null;
        final inventory = UsbInventory.fromJson(
          await provisioner!.execute(account: account, command: 'inventory'),
        );
        if (epoch != _epoch) return;
        usbInventory = inventory;
        final proofReader = readFirmwareProof;
        if (proofReader == null ||
            device == null ||
            article == null ||
            device.state != 'provisioned' ||
            !inventory.targets.any(
              (t) => t.mode == 'app' && t.hardware == device.hardwareUid,
            )) {
          return;
        }
        final key = await IdentityKeyLookup(gateway).find(device, article);
        if (epoch != _epoch) return;
        final proof = await proofReader(account, {
          'role': article.role,
          'device_id': device.id,
          'serial': device.serial,
          'article_id': article.articleId,
          'article_revision_id': article.id,
          'hardware': device.hardwareUid,
          'public_key': key,
        });
        if (epoch != _epoch) return;
        final source = proof['build'] as String;
        installedFirmware = (
          deviceId: device.id,
          hardware: device.hardwareUid!,
          source: source,
          version: inventory.builds
              .where((b) => b.role == article.role && b.source == source)
              .firstOrNull
              ?.version,
        );
      }, refreshRegistry: false);

  void _provisionCheckpoint(int epoch) {
    if (epoch != _epoch || _cancelProvisioning) throw BenchCancelled();
  }

  void _stage(String value) {
    provisioningStage = value;
    _changed();
  }

  Json _proofReport(Json report) {
    Json frame(String key) {
      final data = report[key] as Json;
      final keys = data.keys.toList()..sort();
      return {for (final name in keys) name: data[name]};
    }

    return {'before': frame('before'), 'after': frame('after')};
  }

  void _confirmed(String deviceId, Json report) {
    final device = registry!.devices.where((d) => d.id == deviceId).firstOrNull;
    if (device == null ||
        device.state != 'provisioned' ||
        device.hardwareUid != (report['after'] as Json)['hardware']) {
      throw const ProvisioningFailure(
        'Registry confirmation is incomplete. Your proof is retained; retry its upload.',
      );
    }
  }

  void _checkProvisioningAttempt(
    Json attempt,
    String requestId,
    DeviceRecord device,
    ArticleRevision article,
    UsbTarget target,
    FirmwareBuild build,
  ) {
    final attemptRole = attempt.containsKey('role') ? attempt['role'] : 'Link';
    if (attemptRole != article.role ||
        attempt['request_id'] != requestId ||
        attempt['device_id'] != device.id ||
        attempt['serial'] != device.serial ||
        attempt['article_id'] != article.articleId ||
        attempt['article_revision_id'] != device.revisionId ||
        attempt['hardware'] != target.hardware ||
        attempt['source'] != build.source ||
        attempt['artifact'] != build.artifact ||
        !{'started', 'completed'}.contains(attempt['state'])) {
      throw const ProvisioningFailure(
        'The server attempt does not match this device/build. Keep the reservation and refresh.',
      );
    }
  }

  Future<void> provision(
    DeviceRecord device,
    ArticleRevision article,
    UsbTarget target,
    FirmwareBuild build, {
    Future<bool> Function(StoragePreparation)? confirmPreparation,
  }) async {
    final account = gateway.accountId;
    if (account == null) return;
    final epoch = _epoch;
    String? requestId;
    final parameters =
        'provision\n${device.id}\n${target.hardware}\n${build.source}\n${build.artifact}';
    Json? record;
    await action(
      () async {
        provisioningDeviceId = device.id;
        provisioningOutcome = ProvisioningOutcome.pending;
        readback = null;
        readbackDeviceId = null;
        readbackSaved = false;
        if (!provisioningAvailable ||
            !{'Link', 'Core'}.contains(article.role) ||
            build.role != article.role ||
            !device.serial.startsWith('D') ||
            device.ownerId != null ||
            device.state == 'retired' ||
            (device.hardwareUid != null &&
                device.hardwareUid != target.hardware)) {
          throw const ProvisioningFailure(
            'Choose an unclaimed development device, matching product firmware and USB device.',
          );
        }
        _cancelProvisioning = false;
        readback = null;
        readbackDeviceId = null;
        readbackSaved = false;
        _stage('Saving the provisioning attempt…');
        requestId = await journal.reservation(account, parameters, _idFactory);
        _provisionCheckpoint(epoch);
        _stage('Checking operator access and device binding…');
        final backend = gateway as ProvisioningGateway;
        final attempt = await backend.beginProvisioning(
          requestId: requestId!,
          deviceId: device.id,
          hardware: target.hardware,
          build: build,
        );
        _provisionCheckpoint(epoch);
        _checkProvisioningAttempt(
          attempt,
          requestId!,
          device,
          article,
          target,
          build,
        );
        Future<void> retain(Json report) async {
          record = {
            'id': requestId,
            'kind': 'provisioning',
            'device_id': device.id,
            'parameters': parameters,
            'report': report,
            'requires_control_storage': true,
          };
          await journal.save(account, record!);
          if (epoch != _epoch) return;
          readback = report;
          readbackDeviceId = device.id;
          pendingEvidence = (await journal.pending(account)).length;
        }

        Json report;
        if (attempt['state'] == 'completed') {
          report = _proofReport(attempt['report'] as Json);
        } else {
          if (target.mode == 'bootloader') {
            _stage('Installing firmware. Keep the device connected…');
            await provisioner!.execute(
              account: account,
              command: 'install',
              parameters: {
                'hardware': target.hardware,
                'manifest': build.manifest,
                'volume': target.volume,
              },
            );
            _provisionCheckpoint(epoch);
          }
          _stage('Inspecting identity storage…');
          Future<StoragePreparation> inspect(
            String command,
            Json binding, {
            String? token,
            bool control = false,
          }) async {
            final result = await provisioner!.execute(
              account: account,
              command: command,
              parameters: {
                ...binding,
                'manifest': build.manifest,
                'inspection_token': ?token,
              },
            );
            _provisionCheckpoint(epoch);
            return StoragePreparation.fromJson(
              result,
              binding,
              control: control,
            );
          }

          final preparation = await inspect('inspect-storage', attempt);
          if (preparation.required) {
            if (device.state != 'reserved') {
              throw const ProvisioningFailure(
                'Previously provisioned identity needs diagnosis. Storage preparation is disabled.',
              );
            }
            _stage('Waiting for identity storage preparation confirmation…');
            if (confirmPreparation == null ||
                !await confirmPreparation(preparation)) {
              throw BenchCancelled();
            }
            _provisionCheckpoint(epoch);
            // Approval can remain open while an account/operator grant changes.
            // Reauthorize the exact same request before any destructive command.
            final fresh = await backend.beginProvisioning(
              requestId: requestId!,
              deviceId: device.id,
              hardware: target.hardware,
              build: build,
            );
            _provisionCheckpoint(epoch);
            _checkProvisioningAttempt(
              fresh,
              requestId!,
              device,
              article,
              target,
              build,
            );
            if (fresh['state'] != 'started' || fresh['public_key'] != null) {
              throw const ProvisioningFailure(
                'Identity was registered while waiting. Keep the device and inspect again.',
              );
            }
            _stage('Preparing and verifying identity storage…');
            final prepared = await inspect(
              'prepare-storage',
              fresh,
              token: preparation.token,
            );
            if (prepared.status != 'ready') {
              throw const ProvisioningFailure(
                'Identity storage did not verify ready. Keep the reservation and inspect the saved diagnostic.',
              );
            }
          }
          _stage('Verifying identity and key before and after reboot…');
          // The firmware-owned runner verifies the target/source, reuses any
          // committed key and persists proof checkpoints before returning.
          report = _proofReport(
            await provisioner!.execute(
              account: account,
              command: 'provision',
              parameters: attempt,
            ),
          );
          // Retain proof even if cancellation/logout happened while Python returned.
          // It cannot be uploaded until the distinct control inspection completes.
          await retain(report);
          _provisionCheckpoint(epoch);
          _stage('Checking all six authority storage pages…');
          final after = report['after'] as Json;
          final reconcileCore =
              article.role == 'Core' &&
              device.state == 'provisioned' &&
              attempt['public_key'] == after['public_key'];
          final selection = <String, dynamic>{
            for (final key in [
              'device_id',
              'serial',
              'article_id',
              'article_revision_id',
              'hardware',
              'source',
              'artifact',
            ])
              key: attempt[key],
            'role': article.role,
            'public_key': after['public_key'],
            if (reconcileCore) 'allow_initialized_core': true,
          };
          final authority = await provisioner!.execute(
            account: account,
            command: 'factory-authority-inspection',
            parameters: selection,
          );
          _provisionCheckpoint(epoch);
          final initializedEmpty =
              reconcileCore &&
              authority['classification'] == 'existing' &&
              authority['initialized_empty'] == true;
          if ((authority['classification'] != 'blank' && !initializedEmpty) ||
              !hexId(authority['boot'] as String? ?? '', 32)) {
            throw const ProvisioningFailure(
              'Authority storage needs review. Keep this board with its reservation for a factory storage review.',
            );
          }
          _stage('Inspecting control storage…');
          final control = await inspect(
            'inspect-control-storage',
            attempt,
            control: true,
          );
          if (initializedEmpty &&
              (control.boot != authority['boot'] || control.required)) {
            throw const ProvisioningFailure(
              'CORE control storage did not verify ready on the inspected boot. Keep the saved proof and inspect again in normal USB mode.',
            );
          }
          if (control.required) {
            _stage('Waiting for control storage preparation confirmation…');
            if (confirmPreparation == null ||
                !await confirmPreparation(control)) {
              throw BenchCancelled();
            }
            _provisionCheckpoint(epoch);
            final fresh = await backend.beginProvisioning(
              requestId: requestId!,
              deviceId: device.id,
              hardware: target.hardware,
              build: build,
            );
            _provisionCheckpoint(epoch);
            _checkProvisioningAttempt(
              fresh,
              requestId!,
              device,
              article,
              target,
              build,
            );
            if (fresh['state'] != 'started' ||
                fresh['public_key'] != attempt['public_key']) {
              throw const ProvisioningFailure(
                'Device registration changed while waiting. Inspect control storage again.',
              );
            }
            _stage('Preparing and verifying control storage…');
            final prepared = await inspect(
              'prepare-control-storage',
              fresh,
              token: control.token,
              control: true,
            );
            if (prepared.status != 'ready') {
              throw const ProvisioningFailure(
                'Control storage did not verify ready. Keep the saved evidence and inspect again.',
              );
            }
          }
        }
        await retain(report);
        if (epoch != _epoch) return;
        _provisionCheckpoint(epoch);
        // An already-completed server attempt can be reconciled after a crash.
        // Only a run which actually checked both stores earns a local receipt.
        if (attempt['state'] == 'started') {
          await journal.confirmControlStorage(account, record!);
        }
        _provisionCheckpoint(epoch);
        _stage('Confirming provisioning with the server…');
        await backend.completeProvisioning(
          requestId: requestId!,
          deviceId: device.id,
          report: report,
        );
      },
      onError: (error) {
        provisioningOutcome = error is BenchCancelled
            ? ProvisioningOutcome.pending
            : ProvisioningOutcome.failed;
      },
      afterRefresh: () async {
        _confirmed(device.id, record!['report'] as Json);
        await journal.synced(account, requestId!);
        await journal.acknowledgeReservation(account, parameters, requestId!);
        if (epoch == _epoch) {
          readbackSaved = true;
          provisioningOutcome = ProvisioningOutcome.successful;
          pendingEvidence = (await journal.pending(account)).length;
        }
      },
    );
  }

  Future<void> syncEvidence() => action(
    () async {
      final epoch = _epoch;
      final account = gateway.accountId!;
      for (final record in await journal.pending(account)) {
        if (epoch != _epoch) return;
        final id = record['id'] as String,
            device = record['device_id'] as String;
        if (record['kind'] == 'provisioning') {
          if (record['requires_control_storage'] == true &&
              !await journal.controlStorageConfirmed(account, record)) {
            throw const ProvisioningFailure(
              'Control storage verification is pending, or the authority inspection is missing. Use Verify and provision with the device in normal USB mode before uploading.',
            );
          }
          final report = record['report'] as Json;
          provisioningDeviceId = device;
          provisioningOutcome = ProvisioningOutcome.pending;
          readbackSaved = false;
          _changed();
          await (gateway as ProvisioningGateway).completeProvisioning(
            requestId: id,
            deviceId: device,
            report: report,
          );
          if (epoch != _epoch) return;
          final fresh = await gateway.load();
          if (epoch != _epoch) return;
          registry = fresh;
          _confirmed(device, report);
          await journal.synced(account, id);
          await journal.acknowledgeReservation(
            account,
            record['parameters'] as String,
            id,
          );
          if (epoch == _epoch) {
            readback = report;
            readbackDeviceId = device;
            readbackSaved = true;
            provisioningOutcome = ProvisioningOutcome.successful;
          }
        } else {
          await gateway.recordDiagnostic(
            requestId: id,
            deviceId: device,
            report: record['report'] as Json,
          );
          await journal.synced(account, id);
        }
      }
      if (epoch == _epoch) {
        pendingEvidence = (await journal.pending(account)).length;
      }
    },
    onError: (_) {
      if (provisioningOutcome == ProvisioningOutcome.pending) {
        provisioningOutcome = ProvisioningOutcome.failed;
      }
    },
  );

  Future<void> cancel() async {
    _cancelProvisioning = true;
    try {
      await provisioner?.cancel();
    } finally {
      await runner.cancel();
    }
  }

  Future<void> signOut() async {
    final epoch = ++_epoch;
    access = Access.signedOut;
    _requestedEmail = null;
    _queuedLink = null;
    registry = null;
    readback = null;
    readbackSaved = false;
    pendingEvidence = 0;
    usbInventory = null;
    installedFirmware = null;
    provisioningStage = null;
    provisioningDeviceId = null;
    verifiedReportStorage = null;
    provisioningOutcome = null;
    _cancelProvisioning = true;
    busy = true;
    message = null;
    _changed();
    try {
      try {
        try {
          try {
            await _leaveBench();
          } finally {
            await provisioner?.cancel();
          }
        } finally {
          await runner.cancel();
        }
      } catch (_) {
        /* SDK logout must still run if process cleanup fails. */
      }
      await _signingIn?.future;
      await gateway.signOut();
    } catch (_) {
      /* UI stays signed out. */
    } finally {
      if (epoch == _epoch) {
        busy = false;
        _changed();
      }
    }
  }

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    ++_epoch;
    _closing = _closeResources();
    // Native window teardown is synchronous. Retain the future for callers
    // that can await cleanup; never leak an unhandled asynchronous error.
    unawaited(_closing!.catchError((Object _) {}));
    super.dispose();
  }
}
