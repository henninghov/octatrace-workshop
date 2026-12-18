import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:octatrace_workshop/domain/bench_definition.dart';
import 'package:octatrace_workshop/domain/claimed_update.dart';
import 'package:octatrace_workshop/domain/provisioning.dart';
import 'package:octatrace_workshop/domain/registry.dart';
import 'package:octatrace_workshop/services/evidence_journal.dart';

const account = '11111111-1111-4111-8111-111111111111';
const otherAccount = '22222222-2222-4222-8222-222222222222';
const deviceId = '33333333-3333-4333-8333-333333333333';
const articleId = '44444444-4444-4444-8444-444444444444';
const revisionId = '55555555-5555-4555-8555-555555555555';
const hardware = '1111111111111111';
final key = '04${'22' * 64}';
const oldSource =
    '0732191cbe923516aa34a5dd0c43359cdfc4b2fcadf4ba8738ae16966afc331e';
const newSource =
    '93dd066c1d5a872a4335d11f7cf50d08b87cd3192898856ab4c924583c94f36e';
const artifact =
    'a862a12f4f4f361d2d0c9084fed52c5c99c47457076778fa9e35fef63bc0a397';

Json deviceJson({String? owner = account}) => {
  'id': deviceId,
  'serial': 'D123456789012',
  'article_revision_id': revisionId,
  'provisioning_state': 'provisioned',
  'owner_user_id': owner,
  'hardware_uid': hardware,
};
final device = DeviceRecord.fromJson(deviceJson());
final article = ArticleRevision.fromJson({
  'id': revisionId,
  'article_id': articleId,
  'code': 'SYNTHETIC',
  'name': 'Synthetic CORE',
  'role': 'Core',
  'revision': 1,
  'case_version': '1',
  'parts': <Object>[],
});
Json event({String role = 'Core'}) {
  Json frame(String boot) => {
    'state': 'ready',
    'device_id': device.id,
    'serial': device.serial,
    'article_id': article.articleId,
    'article_revision_id': article.id,
    'hardware': hardware,
    'role': role,
    'boot': boot,
    'public_key': key,
  };
  final bytes = [
    for (var i = 0; i < key.length; i += 2)
      int.parse(key.substring(i, i + 2), radix: 16),
  ];
  return {
    'event_type': 'provisioned',
    'device_id': device.id,
    'report': {
      'algorithm': 'P256-SHA256',
      'public_key_sha256': sha256.convert(bytes).toString(),
      'verification': {'before': frame('a' * 32), 'after': frame('b' * 32)},
    },
  };
}

class Gateway implements WorkshopGateway {
  String role = 'Core';
  String? currentAccount = account;
  Json selected = deviceJson();
  bool denied = false, missingKey = false;
  int authorizations = 0;
  @override
  String? get accountId => currentAccount;
  @override
  Future<void> authorizeOperator() async {
    authorizations++;
    if (denied) throw OperatorDenied();
  }

  @override
  Future<Registry> load() async => Registry.fromJson({
    'devices': [selected],
    'articles': [
      {
        'id': revisionId,
        'article_id': articleId,
        'code': 'SYNTHETIC',
        'name': 'Synthetic CORE',
        'role': role,
        'revision': 1,
        'case_version': '1',
        'parts': <Object>[],
      },
    ],
    'runs': missingKey ? <Object>[] : [event(role: role)],
  });
  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

class Runner implements ProvisioningRunner {
  String mode = 'app';
  String role = 'Core';
  String buildSource = newSource, buildArtifact = artifact;
  bool noTarget = false, noBuild = false, badInstall = false;
  Object? installFailure;
  final commands = <String>[];
  @override
  Future<Json> execute({
    required String account,
    required String command,
    Json parameters = const {},
  }) async {
    commands.add(command);
    if (command == 'inventory') {
      return {
        'targets': noTarget
            ? <Object>[]
            : [
                {
                  'hardware': hardware,
                  'mode': mode,
                  'label': 'synthetic',
                  if (mode == 'bootloader') 'volume': '/Volumes/SYNTHETIC',
                },
              ],
        'builds': noBuild
            ? <Object>[]
            : [
                {
                  'role': role,
                  'source': buildSource,
                  'artifact': buildArtifact,
                  'version': '0.4.0',
                  'manifest': '/synthetic/manifest.json',
                  'label': 'CORE',
                },
              ],
      };
    }
    if (installFailure != null) throw installFailure!;
    return {
      'installed': true,
      'hardware': hardware,
      'source': buildSource,
      'artifact': badInstall ? '0' * 64 : buildArtifact,
    };
  }

  @override
  Future<void> cancel() async {}
}

class UpdateRegistry implements FirmwareUpdateRegistry {
  final challenge = 'f' * 64;
  bool available = false;
  final confirmations = <Json>[];

  @override
  Future<String> beginFirmwareUpdate(
    Json update,
    FirmwareBuild image,
    Json before,
  ) async {
    expect(update['before_source'], oldSource);
    expect(update['after_artifact'], image.artifact);
    expect(before['build'], oldSource);
    return challenge;
  }

  @override
  Future<void> confirmFirmwareUpdate(Json update) async {
    confirmations.add(Map.of(update));
    if (!available) throw StateError('registry unavailable');
  }
}

void main() {
  late Directory temp;
  late EvidenceJournal store;
  late Gateway gateway;
  late Runner runner;
  late String guide;
  late BenchDefinition definition;
  var serial = 0;
  var current = true;
  var sameBoot = false;
  var bootBeforeSource = oldSource;
  var proofFails = false;
  var postProofFails = false;
  final calls = <String>[];
  Future<Json> proof(String account, Json selection, BenchDefinition _) async {
    calls.add(selection['source']);
    if (proofFails || (postProofFails && selection['source'] == newSource)) {
      throw const FormatException('proof failed');
    }
    return {
      ...selection,
      'build': selection['source'],
      'state': 'ready',
      'busy': false,
      'failed': false,
      'public_key': key,
      'challenge': 'c' * 64,
      'signature': 'd' * 128,
      'boot': selection['source'] == bootBeforeSource || sameBoot
          ? 'a' * 32
          : 'b' * 32,
    };
  }

  ClaimedUpdateSession session({
    String? snapshot,
    ArticleRevision? selectedArticle,
    UpdateProof? proofReader,
    bool catalogue = false,
    FirmwareUpdateRegistry? updateRegistry,
  }) => ClaimedUpdateSession(
    account: account,
    device: device,
    article: selectedArticle ?? article,
    gateway: gateway,
    runner: runner,
    prove: proofReader ?? proof,
    store: store,
    definition: definition,
    guideSnapshot: catalogue ? null : snapshot ?? guide,
    updateRegistry: updateRegistry,
    now: () => DateTime.utc(2026, 11, 22),
    workshopFingerprint: () async => 'f' * 64,
    newId: () =>
        'aaaaaaaa-aaaa-4aaa-8aaa-${(++serial).toString().padLeft(12, '0')}',
    current: () => current,
  );
  setUp(() async {
    temp = await Directory.systemTemp.createTemp('claimed-update-test-');
    store = EvidenceJournal(temp);
    gateway = Gateway();
    runner = Runner();
    guide = File('assets/bench/claimed-firmware-update.v1.json')
        .readAsStringSync();
    definition = BenchDefinition.fromSnapshot(
      File(BenchDefinition.inspectionAsset).readAsStringSync(),
    );
    current = true;
    sameBoot = false;
    bootBeforeSource = oldSource;
    proofFails = false;
    postProofFails = false;
    calls.clear();
  });
  tearDown(() async => temp.delete(recursive: true));

  test('interrupted catalogue update recovers with newer signed proof dependencies', () async {
    definition = BenchDefinition.fromSnapshot(
      File(BenchDefinition.inspectionV2Asset).readAsStringSync(),
    );
    var mayFlush = true;
    store = EvidenceJournal(temp, flushUpdateIntent: () async => mayFlush);
    final registry = UpdateRegistry()..available = true;
    var wrongChallenge = false;
    final dependencyDigests = <String>[];
    Future<Json> readProof(
      String account,
      Json selection,
      BenchDefinition dependency,
    ) async {
      dependencyDigests.add(dependency.snapshotDigest);
      return {
        ...await proof(account, {
          ...selection,
          'source': selection['source'] ?? oldSource,
        }, dependency),
        'challenge': wrongChallenge
            ? 'e' * 64
            : selection['challenge'] ?? 'c' * 64,
      };
    }

    final update = session(
      catalogue: true,
      updateRegistry: registry,
      proofReader: readProof,
    );
    final image = UsbInventory.fromJson(
      await runner.execute(account: account, command: 'inventory'),
    ).builds.single;
    await update.preflight(operatorReady: true, image: image);
    runner.mode = 'bootloader';
    runner.installFailure = StateError('lost USB reply');
    await expectLater(update.install(confirmed: true), throwsStateError);
    final interrupted = (await store.pendingUpdate(account, hardware))!;
    expect(
      interrupted['owner_dependency_guide_sha256'],
      BenchDefinition.inspectionV2Digest,
    );
    expect(dependencyDigests.last, BenchDefinition.inspectionV2Digest);
    runner.mode = 'app';
    definition = BenchDefinition.fromSnapshot(
      File(BenchDefinition.updateIdentityAsset).readAsStringSync(),
    );
    final reviewer = session(
      catalogue: true,
      updateRegistry: registry,
      proofReader: readProof,
    );
    expect(await reviewer.checkPending(), isTrue);
    wrongChallenge = true;
    await expectLater(reviewer.reviewInterrupted(), throwsFormatException);
    expect(dependencyDigests.last, BenchDefinition.updateIdentityDigest);
    wrongChallenge = false;
    mayFlush = false;
    await expectLater(
      reviewer.reviewInterrupted(),
      throwsA(isA<FileSystemException>()),
    );
    expect(
      (await store.pendingUpdate(account, hardware))?['phase'],
      'verified',
    );
    final reopened = session(
      catalogue: true,
      updateRegistry: registry,
      proofReader: readProof,
    );
    expect(await reopened.checkPending(), isTrue);
    expect(reopened.canSyncRegistry, isTrue);
    mayFlush = true;
    await reopened.syncRegistry();
    expect(reopened.phase, 'verified');
    expect(reopened.report?['guide_snapshot'], interrupted['guide_snapshot']);
    expect(
      reopened.report?['review']['previous_phase'],
      'interrupted_after_write',
    );
    expect(registry.confirmations, hasLength(1));
    expect(
      runner.commands.where((command) => command == 'install'),
      hasLength(1),
    );
  });

  test('qualified recovery firmware closes the previous intent and retains its evidence', () async {
    var mayFlush = true;
    store = EvidenceJournal(temp, flushUpdateIntent: () async => mayFlush);
    final registry = UpdateRegistry()..available = true;
    final recoveredSource = '9' * 64;
    final recoveredArtifact = '8' * 64;
    var observedSource = oldSource;
    Future<Json> readProof(
      String account,
      Json selection,
      BenchDefinition dependency,
    ) async {
      final result = await proof(account, {
        ...selection,
        'source': selection['source'] ?? observedSource,
      }, dependency);
      return {
        ...result,
        'challenge':
            selection['challenge'] ??
            (observedSource == oldSource ? 'c' : 'e') * 64,
      };
    }

    final attempt = session(
      catalogue: true,
      updateRegistry: registry,
      proofReader: readProof,
    );
    final image = UsbInventory.fromJson(
      await runner.execute(account: account, command: 'inventory'),
    ).builds.single;
    await attempt.preflight(operatorReady: true, image: image);
    runner.mode = 'bootloader';
    runner.installFailure = StateError('interrupted');
    await expectLater(attempt.install(confirmed: true), throwsStateError);
    final original = (await store.pendingUpdate(account, hardware))!;
    final review = session(
      catalogue: true,
      updateRegistry: registry,
      proofReader: readProof,
    );
    expect(await review.checkPending(), isTrue);
    expect(review.canReviewRecovered, isTrue);
    runner.mode = 'app';
    await expectLater(
      review.reviewInterrupted(recovered: true),
      throwsFormatException,
    );
    observedSource = newSource;
    await expectLater(
      review.reviewInterrupted(recovered: true),
      throwsFormatException,
    );
    observedSource = recoveredSource;
    await expectLater(
      review.reviewInterrupted(recovered: true),
      throwsFormatException,
    );
    expect(await store.pendingUpdate(account, hardware), original);

    runner.buildSource = recoveredSource;
    runner.buildArtifact = recoveredArtifact;
    mayFlush = false;
    await expectLater(
      review.reviewInterrupted(recovered: true),
      throwsA(isA<FileSystemException>()),
    );
    final saved = (await store.pendingUpdate(account, hardware))!;
    expect(saved['phase'], 'superseded_after_write');
    expect(saved['after_source'], newSource);
    expect(saved['guide_snapshot'], original['guide_snapshot']);
    expect(saved['after_proof'], isNull);
    expect(saved['review']['identity_proof']['build'], recoveredSource);
    expect(saved['review']['recovered_artifact'], recoveredArtifact);
    expect(saved['review']['previous_phase'], 'interrupted_after_write');
    expect(
      File(await store.exportUpdate(original, temp.path)).existsSync(),
      isTrue,
    );

    final reopened = session(
      catalogue: true,
      updateRegistry: registry,
      proofReader: readProof,
    );
    expect(await reopened.checkPending(), isTrue);
    expect(reopened.canReviewRecovered, isTrue);
    expect(reopened.canReviewInterrupted, isFalse);
    mayFlush = true;
    runner.buildArtifact = '7' * 64;
    await expectLater(
      reopened.reviewInterrupted(recovered: true),
      throwsFormatException,
    );
    runner.buildArtifact = recoveredArtifact;
    await reopened.reviewInterrupted(recovered: true);
    expect(reopened.report, saved);
    expect(await store.pendingUpdate(account, hardware), isNull);
    expect(registry.confirmations, isEmpty);
    expect(
      runner.commands.where((command) => command == 'install'),
      hasLength(1),
    );
  });

  test('catalogue update binds an exact image and retries registry confirmation without writing again', () async {
    final registry = UpdateRegistry();
    Future<Json> catalogueProof(
      String account,
      Json selection,
      BenchDefinition dependency,
    ) async => {
      ...await proof(account, {
        ...selection,
        'source': selection['source'] ?? oldSource,
      }, dependency),
      'challenge': selection['challenge'] ?? 'c' * 64,
    };
    final update = session(
      catalogue: true,
      updateRegistry: registry,
      proofReader: catalogueProof,
    );
    final image = UsbInventory.fromJson(
      await runner.execute(account: account, command: 'inventory'),
    ).builds.single;
    await expectLater(update.reviewInterrupted(), throwsStateError);
    await expectLater(update.syncRegistry(), throwsStateError);
    await expectLater(
      update.preflight(operatorReady: true),
      throwsFormatException,
    );
    await update.preflight(operatorReady: true, image: image);
    expect(update.report?['registry_challenge'], registry.challenge);
    expect(update.report?['before_source'], oldSource);
    runner.mode = 'bootloader';
    runner.buildArtifact = 'd' * 64;
    await expectLater(update.install(confirmed: true), throwsFormatException);
    runner.buildArtifact = artifact;
    await expectLater(update.install(confirmed: true), throwsStateError);
    expect(update.phase, 'awaiting_registry');
    expect(update.canSyncRegistry, isTrue);
    expect(update.report?['after_proof']['build'], newSource);
    final resumed = session(
      catalogue: true,
      updateRegistry: registry,
      proofReader: catalogueProof,
    );
    expect(await resumed.checkPending(), isTrue);
    registry.available = true;
    await resumed.syncRegistry();
    expect(resumed.phase, 'verified');
    expect(await store.pendingUpdate(account, hardware), isNull);
    expect(registry.confirmations, hasLength(2));
    expect(
      registry.confirmations.first['after_proof']['challenge'],
      registry.challenge,
    );
    expect(
      runner.commands.where((command) => command == 'install'),
      hasLength(1),
    );
  });

  test(
    'LINK update uses its pinned guide and retains a verified attempt',
    () async {
      gateway.role = 'Link';
      runner.role = 'Link';
      definition = BenchDefinition.fromSnapshot(
        File(BenchDefinition.reportAsset).readAsStringSync(),
      );
      final link = ArticleRevision.fromJson({
        'id': revisionId,
        'article_id': articleId,
        'code': 'SYNTHETIC',
        'name': 'Synthetic LINK',
        'role': 'Link',
        'revision': 1,
        'case_version': '1',
        'parts': <Object>[],
      });
      final snapshot = File('assets/bench/claimed-link-firmware-update.v1.json')
          .readAsStringSync();
      final parsed = jsonDecode(snapshot) as Json;
      final expected = definition.builds.singleWhere((b) => b.role == 'Link');
      bootBeforeSource = parsed['before_source'];
      runner.buildSource = expected.source;
      runner.buildArtifact = expected.artifact;
      expect(parsed['after_source'], expected.source);
      expect(parsed['after_artifact'], expected.artifact);
      expect(() => session(snapshot: snapshot), throwsFormatException);
      expect(() => session(selectedArticle: link), throwsFormatException);
      final update = session(snapshot: snapshot, selectedArticle: link);
      await update.preflight(operatorReady: true);
      runner.mode = 'bootloader';
      runner.role = 'Core';
      await expectLater(update.install(confirmed: true), throwsFormatException);
      expect(runner.commands, isNot(contains('install')));
      runner.role = 'Link';
      await update.install(confirmed: true);
      expect(update.phase, 'verified');
      expect(update.report!['role'], 'Link');
      expect(update.report!['installation']['artifact'], expected.artifact);
      expect(await store.pendingUpdate(account, hardware), isNull);
    },
  );

  test(
    'LINK interrupted postflight retains the write lock and refuses retry',
    () async {
      gateway.role = 'Link';
      runner.role = 'Link';
      definition = BenchDefinition.fromSnapshot(
        File(BenchDefinition.reportAsset).readAsStringSync(),
      );
      final link = ArticleRevision.fromJson({
        'id': revisionId,
        'article_id': articleId,
        'code': 'SYNTHETIC',
        'name': 'Synthetic LINK',
        'role': 'Link',
        'revision': 1,
        'case_version': '1',
        'parts': <Object>[],
      });
      final snapshot = File('assets/bench/claimed-link-firmware-update.v1.json')
          .readAsStringSync();
      final parsed = jsonDecode(snapshot) as Json;
      bootBeforeSource = parsed['before_source'];
      runner.buildSource = parsed['after_source'];
      runner.buildArtifact = parsed['after_artifact'];
      final update = session(snapshot: snapshot, selectedArticle: link);
      await update.preflight(operatorReady: true);
      runner.mode = 'bootloader';
      proofFails = true;
      await expectLater(update.install(confirmed: true), throwsFormatException);
      expect(update.phase, 'interrupted_after_write');
      expect(await store.pendingUpdate(account, hardware), isNotNull);
      await expectLater(update.install(confirmed: true), throwsStateError);
      expect(runner.commands.where((c) => c == 'install').length, 1);
    },
  );

  test('readiness CORE update uses a separate immutable guide', () {
    final snapshot = File('assets/bench/claimed-firmware-update.v2.json')
        .readAsStringSync();
    final update = session(snapshot: snapshot);
    final readiness = BenchDefinition.fromSnapshot(
      File(BenchDefinition.legacyReadinessAsset).readAsStringSync(),
    );
    final core = readiness.builds.singleWhere((b) => b.role == 'Core');
    expect(update.guide['revision'], 2);
    expect(update.guide['before_source'], newSource);
    expect(update.guide['after_source'], core.source);
    expect(update.guide['after_artifact'], core.artifact);
    expect(
      () => session(snapshot: snapshot.replaceFirst(core.source, '0' * 64)),
      throwsFormatException,
    );
  });

  test(
    'signed application proof resolves an interrupted update without replay',
    () async {
      final attempt = session();
      await attempt.preflight(operatorReady: true);
      runner.mode = 'bootloader';
      runner.installFailure = StateError('lost USB reply');
      await expectLater(attempt.install(confirmed: true), throwsStateError);
      final interrupted = Map<String, dynamic>.from(attempt.report!);
      expect(interrupted['phase'], 'interrupted_after_write');
      final reviewer = session(
        proofReader: (account, selection, definition) async {
          return {
            ...await proof(account, selection, definition),
            'challenge': 'e' * 64,
          };
        },
      );
      expect(await reviewer.checkPending(), isTrue);
      expect(reviewer.canReviewInterrupted, isTrue);
      await expectLater(reviewer.reviewInterrupted(), throwsFormatException);
      runner.mode = 'app';
      sameBoot = true;
      await expectLater(reviewer.reviewInterrupted(), throwsFormatException);
      final reusedChallenge = session();
      await reusedChallenge.checkPending();
      sameBoot = false;
      await expectLater(
        reusedChallenge.reviewInterrupted(),
        throwsFormatException,
      );
      expect(await store.pendingUpdate(account, hardware), interrupted);
      await reviewer.reviewInterrupted();
      expect(reviewer.phase, 'reviewed_after_write');
      expect(reviewer.canReviewInterrupted, isFalse);
      expect(reviewer.report?['review']['identity_proof']['build'], newSource);
      expect(
        reviewer.report?['review']['previous_phase'],
        'interrupted_after_write',
      );
      expect(reviewer.report?.containsKey('installation'), isFalse);
      expect(await store.pendingUpdate(account, hardware), isNull);
      expect(
        runner.commands.where((command) => command == 'install'),
        hasLength(1),
      );
      expect(
        File(await store.exportUpdate(interrupted, temp.path)).existsSync(),
        isTrue,
      );
      expect(File(await reviewer.export(temp.path)).existsSync(), isTrue);
    },
  );

  test(
    'a saved review survives a failure while releasing its reservation',
    () async {
      var mayFlush = true;
      store = EvidenceJournal(temp, flushUpdateIntent: () async => mayFlush);
      final attempt = session();
      await attempt.preflight(operatorReady: true);
      runner.mode = 'bootloader';
      runner.installFailure = StateError('lost USB reply');
      await expectLater(attempt.install(confirmed: true), throwsStateError);
      runner.mode = 'app';
      mayFlush = false;
      Future<Json> freshProof(
        String account,
        Json selection,
        BenchDefinition dependency,
      ) async => {
        ...await proof(account, selection, dependency),
        'challenge': 'e' * 64,
      };
      final first = session(proofReader: freshProof);
      await first.checkPending();
      await expectLater(
        first.reviewInterrupted(),
        throwsA(isA<FileSystemException>()),
      );
      final saved = await store.pendingUpdate(account, hardware);
      expect(saved?['phase'], 'reviewed_after_write');
      final reopened = session(proofReader: freshProof);
      await reopened.checkPending();
      mayFlush = true;
      await reopened.reviewInterrupted();
      expect(reopened.report, saved);
      expect(await store.pendingUpdate(account, hardware), isNull);
    },
  );

  test('delivery CORE update is bound to the prior and new exact builds', () {
    final snapshot = File('assets/bench/claimed-firmware-update.v3.json')
        .readAsStringSync();
    final update = session(snapshot: snapshot);
    final previous = BenchDefinition.fromSnapshot(
      File(BenchDefinition.legacyReadinessAsset).readAsStringSync(),
    );
    final next = BenchDefinition.fromSnapshot(
      File(BenchDefinition.deliveryAsset).readAsStringSync(),
    );
    final core = next.builds.singleWhere((b) => b.role == 'Core');
    expect(update.guide['revision'], 3);
    expect(
      update.guide['before_source'],
      previous.builds.singleWhere((b) => b.role == 'Core').source,
    );
    expect(update.guide['after_source'], core.source);
    expect(update.guide['after_artifact'], core.artifact);
    expect(
      () => session(snapshot: snapshot.replaceFirst(core.source, '0' * 64)),
      throwsFormatException,
    );
  });
  test('installation CORE update binds the current delivery image to the installation build', () {
    final update = session(
      snapshot: File('assets/bench/claimed-firmware-update.v4.json')
          .readAsStringSync(),
    );
    final old = BenchDefinition.fromSnapshot(
      File(BenchDefinition.deliveryAsset).readAsStringSync(),
    ).builds.singleWhere((b) => b.role == 'Core');
    final next = BenchDefinition.fromSnapshot(
      File(BenchDefinition.installationAsset).readAsStringSync(),
    ).builds.singleWhere((b) => b.role == 'Core');
    expect(update.guide['revision'], 4);
    expect(update.guide['before_source'], old.source);
    expect(update.guide['after_source'], next.source);
    expect(update.guide['after_artifact'], next.artifact);
  });

  test(
    'inspection update binds the prior CORE and the new qualified artifact',
    () {
      final previous = BenchDefinition.fromSnapshot(
        File(BenchDefinition.recoveryAsset).readAsStringSync(),
      );
      definition = BenchDefinition.fromSnapshot(
        File(BenchDefinition.authorityAsset).readAsStringSync(),
      );
      final selected = definition.builds.singleWhere(
        (build) => build.role == 'Core',
      );
      final update = session(
        snapshot: File('assets/bench/claimed-firmware-update.v12.json')
            .readAsStringSync(),
      );
      expect(
        update.guide['before_source'],
        previous.builds.singleWhere((build) => build.role == 'Core').source,
      );
      expect(update.guide['after_source'], selected.source);
      expect(update.guide['after_artifact'], selected.artifact);
      expect(update.guide['revision'], 12);
    },
  );

  test('report inspection update binds the last inspected CORE and exact new artifact', () {
    final previous = BenchDefinition.fromSnapshot(
      File(BenchDefinition.authorityAsset).readAsStringSync(),
    );
    definition = BenchDefinition.fromSnapshot(
      File(BenchDefinition.reportAsset).readAsStringSync(),
    );
    final selected = definition.builds.singleWhere(
      (build) => build.role == 'Core',
    );
    final update = session(
      snapshot: File('assets/bench/claimed-firmware-update.v13.json')
          .readAsStringSync(),
    );
    expect(
      update.guide['before_source'],
      previous.builds.singleWhere((build) => build.role == 'Core').source,
    );
    expect(update.guide['after_source'], selected.source);
    expect(update.guide['after_artifact'], selected.artifact);
    expect(update.guide['revision'], 13);
  });

  for (final (checkpoint, revision, dependency, previousDependency) in [
    (
      'C8.8.4',
      4,
      BenchDefinition.c884LinkUpdateAsset,
      BenchDefinition.peerStartupAsset,
    ),
    (
      'C8.8.5.1',
      5,
      BenchDefinition.c885LinkUpdateAsset,
      BenchDefinition.c884LinkUpdateAsset,
    ),
  ]) {
    test(
      '$checkpoint LINK update requires the inspected 0.4.2 image and a fresh boot',
      () async {
        gateway.role = runner.role = 'Link';
        definition = BenchDefinition.fromSnapshot(
          File(dependency).readAsStringSync(),
        );
        final target = definition.builds.single;
        final previous = BenchDefinition.fromSnapshot(
          File(previousDependency).readAsStringSync(),
        ).builds.singleWhere((build) => build.role == 'Link');
        final link = ArticleRevision.fromJson({
          'id': revisionId,
          'article_id': articleId,
          'code': 'SYNTHETIC',
          'name': 'Synthetic LINK',
          'role': 'Link',
          'revision': 1,
          'case_version': '1',
          'parts': <Object>[],
        });
        final snapshot = File(
          'assets/bench/claimed-link-firmware-update.v$revision.json',
        ).readAsStringSync();
        final update = session(snapshot: snapshot, selectedArticle: link);
        expect(update.guide['revision'], revision);
        expect(target.version, '0.4.2');
        expect(update.guide['before_source'], previous.source);
        expect(update.guide['after_source'], target.source);
        expect(update.guide['after_artifact'], target.artifact);
        runner.buildSource = target.source;
        runner.buildArtifact = '0' * 64;
        await expectLater(
          update.preflight(operatorReady: true),
          throwsFormatException,
        );
        expect(runner.commands, isNot(contains('install')));
        runner.buildArtifact = target.artifact;
        bootBeforeSource = previous.source;
        await update.preflight(operatorReady: true);
        runner.mode = 'bootloader';
        await update.install(confirmed: true);
        expect(update.phase, 'verified');
        expect(calls, [previous.source, target.source]);
      },
    );
  }

  for (final (role, startup) in [
    ('Link', false),
    ('Core', false),
    ('Link', true),
    ('Core', true),
  ]) {
    test(
      '$role ${startup ? 'authority startup' : 'peer inspection'} update requires the last inspected image',
      () async {
        final previous = BenchDefinition.fromSnapshot(
          File(
            startup
                ? BenchDefinition.peerInspectionAsset
                : BenchDefinition.reportAsset,
          ).readAsStringSync(),
        ).builds.singleWhere((build) => build.role == role);
        definition = BenchDefinition.fromSnapshot(
          File(
            startup
                ? BenchDefinition.peerStartupAsset
                : BenchDefinition.peerInspectionAsset,
          ).readAsStringSync(),
        );
        final target = definition.builds.singleWhere(
          (build) => build.role == role,
        );
        final selected = ArticleRevision.fromJson({
          'id': revisionId,
          'article_id': articleId,
          'code': 'SYNTHETIC',
          'name': 'Synthetic $role',
          'role': role,
          'revision': 1,
          'case_version': '1',
          'parts': <Object>[],
        });
        gateway.role = role;
        runner.role = role;
        runner.buildSource = target.source;
        runner.buildArtifact = target.artifact;
        final path = role == 'Link'
            ? 'assets/bench/claimed-link-firmware-update.v${startup ? 3 : 2}.json'
            : 'assets/bench/claimed-firmware-update.v${startup ? 15 : 14}.json';
        final snapshot = File(path).readAsStringSync();
        final guide = jsonDecode(snapshot) as Json;
        expect(guide['before_source'], previous.source);
        expect(guide['after_source'], target.source);
        expect(guide['after_artifact'], target.artifact);
        expect(
          guide['owner_dependency_guide_sha256'],
          definition.snapshotDigest,
        );
        final rejected = session(
          snapshot: snapshot,
          selectedArticle: selected,
          proofReader: (account, selection, definition) async => {
            ...await proof(account, selection, definition),
            'build': '9' * 64,
          },
        );
        await expectLater(
          rejected.preflight(operatorReady: true),
          throwsFormatException,
        );
        expect(runner.commands, isNot(contains('install')));
        bootBeforeSource = previous.source;
        final verified = session(snapshot: snapshot, selectedArticle: selected);
        await verified.preflight(operatorReady: true);
        runner.mode = 'bootloader';
        await verified.install(confirmed: true);
        expect(verified.phase, 'verified');
        expect(verified.report!['installation']['artifact'], target.artifact);
      },
    );
  }

  test('Recovery update starts on the permanent-pair image and selects the recovery CORE build', () {
    final update = session(
      snapshot: File('assets/bench/claimed-firmware-update.v11.json')
          .readAsStringSync(),
    );
    final previous = BenchDefinition.fromSnapshot(
      File(BenchDefinition.pairedAsset).readAsStringSync(),
    );
    final next = BenchDefinition.fromSnapshot(
      File(BenchDefinition.recoveryAsset).readAsStringSync(),
    );
    final expected = next.builds.singleWhere((b) => b.role == 'Core');
    expect(
      update.guide['before_source'],
      previous.builds.singleWhere((b) => b.role == 'Core').source,
    );
    expect(update.guide['after_source'], expected.source);
    expect(update.guide['after_artifact'], expected.artifact);
    expect(next.runnerFiles, contains('tools/connection_recovery.py'));
  });

  test('Supervised permanent-pair CORE update starts at the RTC2 image', () {
    final snapshot = File('assets/bench/claimed-firmware-update.v10.json')
        .readAsStringSync();
    final update = session(snapshot: snapshot);
    final previous = BenchDefinition.fromSnapshot(
      File(BenchDefinition.rtc2Asset).readAsStringSync(),
    ).builds.singleWhere((b) => b.role == 'Core');
    final next = BenchDefinition.fromSnapshot(
      File(BenchDefinition.pairedAsset).readAsStringSync(),
    ).builds.singleWhere((b) => b.role == 'Core');
    expect(update.guide['revision'], 10);
    expect(update.guide['before_source'], previous.source);
    expect(update.guide['after_source'], next.source);
    expect(update.guide['after_artifact'], next.artifact);
    expect(
      () => session(snapshot: snapshot.replaceFirst(next.artifact, '0' * 64)),
      throwsFormatException,
    );
  });
  test(
    'Controlled RTC2 idle CORE update binds the prior source and exact image',
    () {
      final snapshot = File('assets/bench/claimed-firmware-update.v9.json')
          .readAsStringSync();
      final update = session(snapshot: snapshot);
      final previous = BenchDefinition.fromSnapshot(
        File(BenchDefinition.legacyRtc2Asset).readAsStringSync(),
      ).builds.singleWhere((b) => b.role == 'Core');
      final next = BenchDefinition.fromSnapshot(
        File(BenchDefinition.rtc2Asset).readAsStringSync(),
      ).builds.singleWhere((b) => b.role == 'Core');
      expect(update.guide['revision'], 9);
      expect(update.guide['before_source'], previous.source);
      expect(update.guide['after_source'], next.source);
      expect(update.guide['after_artifact'], next.artifact);
      expect(
        () => session(snapshot: snapshot.replaceFirst(next.artifact, '0' * 64)),
        throwsFormatException,
      );
    },
  );
  test(
    'RTC2 observation CORE update binds the prior source and exact image',
    () {
      final snapshot = File('assets/bench/claimed-firmware-update.v8.json')
          .readAsStringSync();
      final update = session(snapshot: snapshot);
      final previous = BenchDefinition.fromSnapshot(
        File(BenchDefinition.cryptoKeysAsset).readAsStringSync(),
      ).builds.singleWhere((b) => b.role == 'Core');
      final next = BenchDefinition.fromSnapshot(
        File(BenchDefinition.legacyRtc2Asset).readAsStringSync(),
      ).builds.singleWhere((b) => b.role == 'Core');
      expect(update.guide['revision'], 8);
      expect(update.guide['before_source'], previous.source);
      expect(update.guide['after_source'], next.source);
      expect(update.guide['after_artifact'], next.artifact);
      expect(
        () => session(snapshot: snapshot.replaceFirst(next.artifact, '0' * 64)),
        throwsFormatException,
      );
    },
  );
  test('key lifecycle CORE update binds the prior source and exact image', () {
    final snapshot = File('assets/bench/claimed-firmware-update.v7.json')
        .readAsStringSync();
    final update = session(snapshot: snapshot);
    final previous = BenchDefinition.fromSnapshot(
      File(BenchDefinition.cryptoReentryAsset).readAsStringSync(),
    ).builds.singleWhere((b) => b.role == 'Core');
    final next = BenchDefinition.fromSnapshot(
      File(BenchDefinition.cryptoKeysAsset).readAsStringSync(),
    ).builds.singleWhere((b) => b.role == 'Core');
    expect(update.guide['revision'], 7);
    expect(update.guide['before_source'], previous.source);
    expect(update.guide['after_source'], next.source);
    expect(update.guide['after_artifact'], next.artifact);
    expect(
      () => session(snapshot: snapshot.replaceFirst(next.artifact, '0' * 64)),
      throwsFormatException,
    );
  });
  test(
    'reentry CORE update binds the prior verified source and exact new image',
    () {
      final snapshot = File('assets/bench/claimed-firmware-update.v6.json')
          .readAsStringSync();
      final update = session(snapshot: snapshot);
      final previous = BenchDefinition.fromSnapshot(
        File(BenchDefinition.cryptoProbeAsset).readAsStringSync(),
      ).builds.singleWhere((b) => b.role == 'Core');
      final next = BenchDefinition.fromSnapshot(
        File(BenchDefinition.cryptoReentryAsset).readAsStringSync(),
      ).builds.singleWhere((b) => b.role == 'Core');
      expect(update.guide['revision'], 6);
      expect(update.guide['before_source'], previous.source);
      expect(update.guide['after_source'], next.source);
      expect(update.guide['after_artifact'], next.artifact);
      expect(
        () => session(snapshot: snapshot.replaceFirst(next.artifact, '0' * 64)),
        throwsFormatException,
      );
    },
  );
  test(
    'C8.3 CORE update binds the previously tested source and exact probe image',
    () {
      final snapshot = File('assets/bench/claimed-firmware-update.v5.json')
          .readAsStringSync();
      final update = session(snapshot: snapshot);
      final previous = BenchDefinition.fromSnapshot(
        File(BenchDefinition.startupDiagnosticsAsset).readAsStringSync(),
      ).builds.singleWhere((b) => b.role == 'Core');
      final next = BenchDefinition.fromSnapshot(
        File(BenchDefinition.cryptoProbeAsset).readAsStringSync(),
      ).builds.singleWhere((b) => b.role == 'Core');
      expect(update.guide['revision'], 5);
      expect(update.guide['before_source'], previous.source);
      expect(update.guide['after_source'], next.source);
      expect(update.guide['after_artifact'], next.artifact);
      expect(
        () => session(snapshot: snapshot.replaceFirst(next.artifact, '0' * 64)),
        throwsFormatException,
      );
    },
  );

  test(
    'C8.3 CORE update requires confirmation and verifies both builds',
    () async {
      final previous = BenchDefinition.fromSnapshot(
        File(BenchDefinition.startupDiagnosticsAsset).readAsStringSync(),
      ).builds.singleWhere((b) => b.role == 'Core');
      final next = BenchDefinition.fromSnapshot(
        File(BenchDefinition.cryptoProbeAsset).readAsStringSync(),
      ).builds.singleWhere((b) => b.role == 'Core');
      bootBeforeSource = previous.source;
      runner.buildSource = next.source;
      runner.buildArtifact = next.artifact;
      final s = session(
        snapshot: File('assets/bench/claimed-firmware-update.v5.json')
            .readAsStringSync(),
      );
      await s.preflight(operatorReady: true);
      expect(s.phase, 'awaiting_bootloader');
      runner.mode = 'bootloader';
      await expectLater(s.install(confirmed: false), throwsStateError);
      expect(runner.commands.where((command) => command == 'install'), isEmpty);
      await s.install(confirmed: true);
      expect(s.phase, 'verified');
      expect(calls, [previous.source, next.source]);
      expect(runner.commands, ['inventory', 'inventory', 'install']);
    },
  );

  test('claimed CORE update retains intent and verifies both identities without provisioning', () async {
    final s = session();
    await s.preflight(operatorReady: true);
    expect(s.phase, 'awaiting_bootloader');
    runner.mode = 'bootloader';
    await s.install(confirmed: true);
    expect(s.phase, 'verified');
    expect(calls, [oldSource, newSource]);
    expect(runner.commands, ['inventory', 'inventory', 'install']);
    expect(gateway.authorizations, 3);
    final records = temp
        .listSync(recursive: true)
        .whereType<File>()
        .where((f) => f.path.contains('firmware-updates'))
        .toList();
    expect(records.length, 5);
    final phases = records
        .map(
          (f) => (jsonDecode(f.readAsStringSync())['record'] as Map)['phase'],
        )
        .toSet();
    expect(
      phases,
      containsAll([
        'preflight',
        'awaiting_bootloader',
        'write_started',
        'awaiting_postflight',
        'verified',
      ]),
    );
  });

  test('changed ownership, missing key and unavailable application target block before writing', () async {
    gateway.selected = deviceJson(owner: otherAccount);
    await expectLater(
      session().preflight(operatorReady: true),
      throwsFormatException,
    );
    gateway.selected = deviceJson();
    gateway.missingKey = true;
    await expectLater(
      session().preflight(operatorReady: true),
      throwsFormatException,
    );
    gateway.missingKey = false;
    runner.noTarget = true;
    await expectLater(
      session().preflight(operatorReady: true),
      throwsFormatException,
    );
    expect(runner.commands.where((x) => x == 'install'), isEmpty);
  });

  test(
    'operator can cancel safely before writing; failed proof releases lock',
    () async {
      final s = session();
      await s.preflight(operatorReady: true);
      await s.cancelBeforeWrite();
      expect(s.phase, 'cancelled_before_write');
      proofFails = true;
      await expectLater(
        session().preflight(operatorReady: true),
        throwsFormatException,
      );
      proofFails = false;
      await session().preflight(operatorReady: true);
      expect(runner.commands.where((x) => x == 'install'), isEmpty);
    },
  );

  test('missing bootloader, unqualified build or unconfirmed selection cannot write', () async {
    final s = session();
    await s.preflight(operatorReady: true);
    await expectLater(s.install(confirmed: false), throwsStateError);
    await expectLater(s.install(confirmed: true), throwsFormatException);
    runner.mode = 'bootloader';
    runner.noBuild = true;
    await expectLater(s.install(confirmed: true), throwsFormatException);
    expect(runner.commands.where((x) => x == 'install'), isEmpty);
    await s.cancelBeforeWrite();
  });

  test(
    'an interrupted write is durable and blocks another operator attempt',
    () async {
      final s = session();
      await s.preflight(operatorReady: true);
      runner.mode = 'bootloader';
      runner.installFailure = StateError('connection lost');
      await expectLater(s.install(confirmed: true), throwsStateError);
      expect(s.phase, 'interrupted_after_write');
      runner.mode = 'app';
      runner.installFailure = null;
      await expectLater(
        session().preflight(operatorReady: true),
        throwsA(anything),
      );
      expect(runner.commands.where((x) => x == 'install').length, 1);
    },
  );

  test('changed install evidence, failed post-proof and unchanged boot stay unresolved', () async {
    for (final scenario in ['install', 'proof', 'boot']) {
      await temp.delete(recursive: true);
      temp = await Directory.systemTemp.createTemp('claimed-update-test-');
      store = EvidenceJournal(temp);
      runner = Runner();
      sameBoot = false;
      postProofFails = false;
      final s = session();
      await s.preflight(operatorReady: true);
      runner.mode = 'bootloader';
      runner.badInstall = scenario == 'install';
      postProofFails = scenario == 'proof';
      sameBoot = scenario == 'boot';
      await expectLater(s.install(confirmed: true), throwsFormatException);
      expect(s.phase, 'interrupted_after_write');
    }
  });

  test(
    'durable history rejects conflicting generations and altered bindings',
    () async {
      final s = session();
      await s.preflight(operatorReady: true);
      final report = Map<String, dynamic>.from(s.report!);
      await store.saveUpdate(report); // exact replay is idempotent
      await expectLater(
        store.saveUpdate({...report, 'serial': 'D999999999999'}),
        throwsFormatException,
      );
      final next = {...report, 'generation': 3, 'phase': 'write_started'};
      await expectLater(
        store.saveUpdate({...next, 'owner_id': otherAccount}),
        throwsFormatException,
      );
      await expectLater(
        store.saveUpdate({...next, 'phase': 'verified'}),
        throwsFormatException,
      );
      await expectLater(store.releaseUpdate(next), throwsFormatException);
      final other = {
        ...report,
        'account': otherAccount,
        'id': 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
        'generation': 1,
        'phase': 'preflight',
      };
      await expectLater(
        store.beginUpdate(other),
        throwsA(isA<FileSystemException>()),
      );
      await s.cancelBeforeWrite();
    },
  );

  test(
    'repeat starts and cancellation outside the preflight phase are refused',
    () async {
      final s = session();
      await expectLater(s.cancelBeforeWrite(), throwsStateError);
      await s.preflight(operatorReady: true);
      await expectLater(s.preflight(operatorReady: true), throwsStateError);
      await s.cancelBeforeWrite();
    },
  );

  test(
    'restart finds unresolved evidence and refuses another account',
    () async {
      final first = session();
      expect(await first.checkPending(), isFalse);
      await first.preflight(operatorReady: true);
      runner.mode = 'bootloader';
      runner.installFailure = StateError('interrupted');
      await expectLater(first.install(confirmed: true), throwsStateError);
      final restarted = session();
      expect(await restarted.checkPending(), isTrue);
      expect(restarted.phase, 'review_required');
      final retained = await restarted.export(temp.path);
      expect(await File(retained).exists(), isTrue);
      await expectLater(restarted.install(confirmed: true), throwsStateError);
      await expectLater(
        store.pendingUpdate(otherAccount, hardware),
        throwsFormatException,
      );
    },
  );

  test(
    'corrupt or missing update evidence remains blocked for review',
    () async {
      final first = session();
      await first.preflight(operatorReady: true);
      final records = temp
          .listSync(recursive: true)
          .whereType<File>()
          .where((f) => f.path.contains('firmware-updates'))
          .toList();
      final latest = records.firstWhere((f) => f.path.endsWith('/2.json'));
      await latest.writeAsString('{"record":{},"sha256":"invalid"}');
      await expectLater(session().checkPending(), throwsFormatException);
      await latest.delete();
      final firstFile = records.firstWhere((f) => f.path.endsWith('/1.json'));
      await firstFile.delete();
      await expectLater(session().checkPending(), throwsFormatException);
    },
  );

  test(
    'missing operator access and altered guide block the workflow',
    () async {
      expect(() => session(snapshot: 'modified'), throwsFormatException);
      gateway.denied = true;
      await expectLater(
        session().preflight(operatorReady: true),
        throwsA(isA<OperatorDenied>()),
      );
      gateway.denied = false;
      current = false;
      await expectLater(
        session().preflight(operatorReady: true),
        throwsA(isA<SessionExpired>()),
      );
      expect(runner.commands, isEmpty);
    },
  );
  test(
    'preflight requires explicit stopped and saved-work confirmation',
    () async {
      final s = session();
      await expectLater(s.preflight(operatorReady: false), throwsStateError);
      expect(runner.commands, isEmpty);
      expect(gateway.authorizations, 0);
    },
  );
  test(
    'preflight blocks if the exact qualified image is unavailable',
    () async {
      runner.noBuild = true;
      await expectLater(
        session().preflight(operatorReady: true),
        throwsFormatException,
      );
      expect(calls, isEmpty);
      expect(runner.commands, ['inventory']);
    },
  );

  test('device update lock also protects a second environment', () async {
    final s = session();
    await s.preflight(operatorReady: true);
    final alternate = EvidenceJournal(
      Directory('${temp.path}/other-environment'),
      updateLocks: Directory('${temp.path}/update-locks'),
    );
    final record = {
      ...s.report!,
      'account': otherAccount,
      'id': 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      'generation': 1,
      'phase': 'preflight',
    };
    await expectLater(
      alternate.beginUpdate(record),
      throwsA(isA<FileSystemException>()),
    );
    await s.cancelBeforeWrite();
  });
  test(
    'private report export verifies durable bytes and rejects invalid folders',
    () async {
      final s = session();
      await expectLater(s.export(temp.path), throwsStateError);
      await s.preflight(operatorReady: true);
      await expectLater(
        s.export('relative'),
        throwsA(isA<FileSystemException>()),
      );
      final path = await s.export(temp.path);
      expect(await File(path).exists(), isTrue);
      expect(await s.export(temp.path), path);
      final envelope = jsonDecode(await File(path).readAsString()) as Map;
      expect((envelope['record'] as Map)['phase'], 'awaiting_bootloader');
      final records = temp
          .listSync(recursive: true)
          .whereType<File>()
          .where((f) => f.path.contains('firmware-updates'))
          .toList();
      final latest = records.firstWhere((f) => f.path.endsWith('/2.json'));
      await latest.writeAsString('damaged');
      await expectLater(s.export(temp.path), throwsFormatException);
    },
  );
  test(
    'a failed intent flush blocks the firmware write and any retry',
    () async {
      store = EvidenceJournal(temp, flushUpdateIntent: () async => false);
      final s = session();
      await s.preflight(operatorReady: true);
      runner.mode = 'bootloader';
      await expectLater(
        s.install(confirmed: true),
        throwsA(isA<FileSystemException>()),
      );
      expect(runner.commands.where((x) => x == 'install'), isEmpty);
      await expectLater(
        store.saveUpdate(s.report!),
        throwsA(isA<FileSystemException>()),
      );
      final restarted = session();
      expect(await restarted.checkPending(), isTrue);
      expect(restarted.phase, 'review_required');
    },
  );
  test('ownership changes after proof stop installation', () async {
    final s = session();
    await s.preflight(operatorReady: true);
    gateway.selected = deviceJson(owner: otherAccount);
    runner.mode = 'bootloader';
    await expectLater(s.install(confirmed: true), throwsFormatException);
    expect(runner.commands.where((x) => x == 'install'), isEmpty);
  });
  test('changed proof binding and sign-out stop before any write', () async {
    Future<Json> wrongProof(
      String account,
      Json selection,
      BenchDefinition _,
    ) async => {
      ...selection,
      'build': '0' * 64,
      'state': 'ready',
      'busy': false,
      'failed': false,
      'public_key': key,
      'boot': 'a' * 32,
      'challenge': 'c' * 64,
      'signature': 'd' * 128,
    };
    final invalid = ClaimedUpdateSession(
      account: account,
      device: device,
      article: article,
      gateway: gateway,
      runner: runner,
      prove: wrongProof,
      store: store,
      definition: definition,
      guideSnapshot: guide,
      newId: () => 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      now: () => DateTime.utc(2026),
      workshopFingerprint: () async => 'f' * 64,
      current: () => current,
    );
    await expectLater(
      invalid.preflight(operatorReady: true),
      throwsFormatException,
    );
    expect(invalid.phase, 'preflight_failed');
    Future<Json> signedOut(
      String account,
      Json selection,
      BenchDefinition d,
    ) async {
      final frame = await proof(account, selection, d);
      current = false;
      return frame;
    }

    final interrupted = ClaimedUpdateSession(
      account: account,
      device: device,
      article: article,
      gateway: gateway,
      runner: runner,
      prove: signedOut,
      store: store,
      definition: definition,
      guideSnapshot: guide,
      newId: () => 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
      now: () => DateTime.utc(2026),
      workshopFingerprint: () async => 'f' * 64,
      current: () => current,
    );
    await expectLater(
      interrupted.preflight(operatorReady: true),
      throwsA(isA<SessionExpired>()),
    );
    expect(runner.commands.where((x) => x == 'install'), isEmpty);
  });
}
