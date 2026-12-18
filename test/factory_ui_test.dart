import 'dart:async';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_svg/flutter_svg.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:qr_flutter/qr_flutter.dart';
import 'package:octatrace_workshop/domain/bench_definition.dart';
import 'package:octatrace_workshop/domain/bench_session.dart';
import 'package:octatrace_workshop/domain/factory_enrollment.dart';
import 'package:octatrace_workshop/domain/provisioning.dart';
import 'package:octatrace_workshop/domain/registry.dart';
import 'package:octatrace_workshop/domain/workshop_controller.dart';
import 'package:octatrace_workshop/ui/bench_panel.dart';
import 'package:octatrace_workshop/ui/core_rework_panel.dart';
import 'package:octatrace_workshop/ui/workshop_app.dart';

import 'factory_fixtures.dart' as f;
import 'widget_test.dart' as base;
import 'ui_flow_test.dart' show MemoryEvidence;
import 'provisioning_test.dart' as p;
import 'support/bench_fixture.dart' show TestBenchStore;

class ReworkUiGateway extends FactoryUiGateway
    implements FactoryCoreReworkGateway {
  final actions = <String>[];
  Json? active;
  bool legacyRecoveryEligible = false;
  Object? preparedRequestId;
  Completer<void>? holdReply;
  List<Object?>? sentEpochPages;
  final overrides = <String, Json>{};

  @override
  Future<Json> coreReworkRequest(Json request) async {
    final action = request['action'] as String;
    actions.add(action);
    if (overrides[action] case final Json reply) return reply;
    switch (action.replaceFirst('_link_rework', '_core_rework')) {
      case 'active_core_rework':
        return {'active': active};
      case 'prepare_core_rework':
        preparedRequestId = request['request_id'];
        return {
          'challenge': '11' * 32,
          'legacy_recovery_eligible': legacyRecoveryEligible,
        };
      case 'hold_core_rework':
        await holdReply?.future;
        deviceState = 'rework_pending';
        return {'state': 'rework_pending'};
      case 'release_core_rework':
        sentEpochPages = request['epoch_pages'] as List<Object?>?;
        return {'release': 'aa' * 137};
      case 'verify_core_rework_restart':
        return {'state': 'restart_verified'};
      case 'finish_core_rework':
        deviceState = 'provisioned';
        owner = null;
        return {'state': 'provisioned'};
      default:
        throw StateError(action);
    }
  }
}

class ReworkUiRunner extends p.SetupRunner implements FactoryCoreReworkRunner {
  ReworkUiRunner({this.legacyRecovery = false});

  final bool legacyRecovery;
  Json reviewOverrides = {};
  Json resultOverrides = {};
  @override
  Future<Json> execute({
    required String account,
    required String command,
    Json parameters = const {},
  }) async {
    final result = await super.execute(
      account: account,
      command: command,
      parameters: parameters,
    );
    if (command != 'inventory') return result;
    return {
      ...result,
      'builds': [
        {...p.buildJson(), 'role': 'Core'},
      ],
    };
  }

  @override
  Future<Json> runCoreRework(
    String account,
    Json input,
    Future<Json> Function(Json review)? confirm,
  ) async {
    final result = {
      'attempt_id': input['attempt_id'],
      'rework_id': input['rework_id'],
    };
    if (confirm == null) {
      expect(input['verify'], true);
      return {
        ...result,
        'passed': true,
        'cancelled': false,
        'restart': {'review': '66' * 298},
      };
    }
    final approved = await confirm({
      'ownership_epoch': 2,
      if (!legacyRecovery) 'phase': 1,
      'storage_sha256': '11' * 32,
      'review_token': '22' * 32,
      'review': '33' * 298,
      'identity_proof': {'boot': '44' * 16, 'signature': '55' * 64},
      if (legacyRecovery) ...{
        'phase': 4,
        'epoch_pages': ['88' * 32, '99' * 32],
      },
      ...reviewOverrides,
    });
    if (approved['confirm'] != true) {
      return {...result, 'passed': false, 'cancelled': true};
    }
    expect(approved['release'], 'aa' * 137);
    return {
      ...result,
      'passed': true,
      'cancelled': false,
      'restart': {'review': '66' * 298},
      ...resultOverrides,
    };
  }
}

class LinkReworkUiRunner extends p.SetupRunner
    implements LinkReworkReviewRunner {
  Json? reviewed;
  List<String>? pageDigests;
  int nextGeneration = 2;

  @override
  Future<Json> reviewLinkRework(String account, Json selection) async {
    expect(account, f.account);
    reviewed = selection;
    return {
      'serial': selection['serial'],
      'source': selection['source'],
      'review': '33' * 298,
      'next_ownership_generation': nextGeneration,
      if (pageDigests != null) 'epoch_pages': pageDigests,
    };
  }
}

class LinkResetUiRunner extends ReworkUiRunner
    implements FactoryLinkReworkRunner {
  LinkResetUiRunner({super.legacyRecovery = true});

  @override
  Future<Json> runLinkRework(
    String account,
    Json input,
    Future<Json> Function(Json review)? confirm,
  ) {
    expect(input['selection']['role'], 'Link');
    return super.runCoreRework(account, input, confirm);
  }
}

class FactoryUiGateway extends p.SetupGateway implements FactoryGateway {
  final backend = f.FactoryFake();
  bool hasProof = true;
  bool reworkFixture = false;
  String? owner;
  String deviceState = 'provisioned';
  String serial = 'D000000000001';
  String environment = 'development';
  String? recordedFirmwareVersion;
  String? recordedFirmwareSource;
  String get fixtureKey => '04${'aa' * 64}';
  String get fixtureKeyDigest =>
      sha256.convert([4, ...List.filled(64, 170)]).toString();

  Json verifiedIdentity(String boot) => {
    'state': 'ready',
    'device_id': f.unit(role: backend.role).id,
    'serial': serial,
    'article_id': f.enrollment,
    'article_revision_id': f.revision,
    'hardware': p.hardware,
    'role': backend.role,
    'boot': boot,
    'public_key': fixtureKey,
  };
  @override
  Future<void> exchangeLink(String code) async {
    account = f.account;
  }

  @override
  Future<Registry> load() async => Registry.fromJson({
    'articles': [
      {
        'id': f.revision,
        'article_id': f.enrollment,
        'code': '${backend.role.toUpperCase()}-SYNTHETIC',
        'name': 'Synthetic fixture',
        'role': backend.role,
        'revision': 1,
        'case_version': 'A',
        'parts': <Json>[],
      },
    ],
    'devices': [
      {
        'id': f.unit(role: backend.role).id,
        'serial': serial,
        'article_revision_id': f.revision,
        'provisioning_state': deviceState,
        'owner_user_id': owner,
        'firmware_version': recordedFirmwareVersion,
        'firmware_source': recordedFirmwareSource,
        if (reworkFixture) 'hardware_uid': p.hardware,
      },
    ],
    'runs': [
      if (hasProof)
        {
          'id': f.proof,
          'device_id': f.unit(role: backend.role).id,
          'operator_user_id': f.account,
          'event_type': 'provisioned',
          if (reworkFixture)
            'report': {
              'algorithm': 'P256-SHA256',
              'public_key_sha256': fixtureKeyDigest,
              'verification': {
                'before': verifiedIdentity('11' * 16),
                'after': verifiedIdentity('22' * 16),
              },
            },
        },
    ],
  });
  @override
  Future<Json> factoryStatus(String id) async {
    final status = await backend.factoryStatus(id);
    if (reworkFixture && status['state'] == 'ready') {
      return {
        ...status,
        'environment': environment,
        'public_key_sha256': fixtureKeyDigest,
        'credential_sha256': sha256.convert([170]).toString(),
      };
    }
    return status;
  }

  @override
  Future<PublicFactoryCredential> publicCredential({
    required String deviceId,
    required String role,
    required String expectedDigest,
  }) async => reworkFixture
      ? PublicFactoryCredential.fromJson(
          {
            'v': 1,
            'device_id': f.unit(role: backend.role).id,
            'role': backend.role,
            'credential': 'aa',
            'credential_sha256': sha256.convert([170]).toString(),
          },
          deviceId: deviceId,
          role: role,
          expectedDigest: expectedDigest,
        )
      : backend.publicCredential(
          deviceId: deviceId,
          role: role,
          expectedDigest: expectedDigest,
        );
  @override
  Future<Json> issueFactory({
    required String requestId,
    required String provisioningRequestId,
    required String deviceId,
    required String role,
  }) => backend.issueFactory(
    requestId: requestId,
    provisioningRequestId: provisioningRequestId,
    deviceId: deviceId,
    role: role,
  );
  @override
  Future<String> revealFactory({
    required String requestId,
    required String deviceId,
  }) => backend.revealFactory(requestId: requestId, deviceId: deviceId);
}

void main() {
  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    final font = FontLoader('Excon')
      ..addFont(rootBundle.load('assets/fonts/Excon-Regular.otf'))
      ..addFont(rootBundle.load('assets/fonts/Excon-Medium.otf'));
    await font.load();
    await const SvgAssetLoader('assets/branding/wordmark.svg').loadBytes(null);
    await (FontLoader(
      'MaterialIcons',
    )..addFont(rootBundle.load('fonts/MaterialIcons-Regular.otf'))).load();
  });
  late FactoryUiGateway gateway;
  late WorkshopController c;
  setUp(() {
    gateway = FactoryUiGateway();
    c = WorkshopController(
      gateway,
      base.Runner(),
      MemoryEvidence(),
      provisioner: p.SetupRunner(),
    );
  });
  tearDown(() => c.dispose());
  Future<void> show(
    WidgetTester t, {
    Size size = const Size(1300, 1100),
    double scale = 1,
  }) async {
    await t.binding.setSurfaceSize(size);
    addTearDown(() => t.binding.setSurfaceSize(null));
    await base.signIn(c);
    await t.pumpWidget(
      Directionality(
        textDirection: TextDirection.ltr,
        child: Banner(
          message: 'SYNTHETIC TEST',
          location: BannerLocation.topEnd,
          child: MediaQuery(
            data: MediaQueryData(textScaler: TextScaler.linear(scale)),
            child: WorkshopApp(controller: c),
          ),
        ),
      ),
    );
    await t.pumpAndSettle();
    await t.tap(find.text('Light mode'));
    await t.pumpAndSettle();
    await t.tap(find.byTooltip('Open device'));
    await t.pumpAndSettle();
  }

  Future<void> tap(WidgetTester t, String text) async {
    await t.ensureVisible(find.text(text));
    await t.tap(find.text(text));
    await t.pumpAndSettle();
  }

  TestBenchStore configureDevelopmentReview({bool withGuide = true}) {
    c.dispose();
    gateway
      ..reworkFixture = true
      ..owner = f.account;
    gateway.backend
      ..role = 'Core'
      ..state = 'ready';
    final store = TestBenchStore();
    c = WorkshopController(
      gateway,
      base.Runner(),
      MemoryEvidence(),
      provisioner: p.SetupRunner(),
      benchFactory: (account) => BenchSession(
        account,
        BenchDefinition.fromSnapshot(
          File(BenchDefinition.asset).readAsStringSync(),
        ),
        store,
        (_, _) async => throw StateError('Unexpected USB discovery'),
        () async {},
        (_, _, {onDiagnostic}) async => throw StateError('Unexpected USB read'),
        () async => 'a' * 64,
        () => f.request,
        () => DateTime.utc(2026, 12, 8),
        peerInspectionDefinition: withGuide
            ? BenchDefinition.fromSnapshot(
                File(BenchDefinition.peerStartupAsset).readAsStringSync(),
              )
            : null,
      ),
    );
    return store;
  }

  testWidgets('development CORE opens the read-only review for that device', (
    t,
  ) async {
    final store = configureDevelopmentReview();
    await show(t);
    expect(find.text('Inspect CORE setup…'), findsNothing);
    await tap(t, 'Danger Zone');
    await tap(t, 'Inspect CORE setup…');
    expect(find.text('Workspace / Test bench'), findsOneWidget);
    expect(
      t.widget<BenchPanel>(find.byType(BenchPanel)).initialDeviceId,
      f.unit(role: 'Core').id,
    );
    expect(c.bench!.definition.observesAuthorityStartup, isTrue);
    expect(store.records, isEmpty);
    expect(gateway.backend.issues, 0);
    expect(gateway.backend.reveals, 0);
  });

  testWidgets(
    'development CORE holds and releases only after approval, then verifies and finalizes',
    (t) async {
      c.dispose();
      final backend = ReworkUiGateway()
        ..reworkFixture = true
        ..owner = f.account;
      backend.backend
        ..role = 'Core'
        ..state = 'ready';
      gateway = backend;
      c = WorkshopController(
        gateway,
        base.Runner(),
        MemoryEvidence(),
        provisioner: ReworkUiRunner(),
      );
      await show(t);
      await tap(t, 'Danger Zone');
      expect(find.text('Factory Reset'), findsOneWidget);
      final registry = await backend.load();
      final device = registry.devices.single,
          article = registry.articles.single;
      final build = FirmwareBuild.fromJson({...p.buildJson(), 'role': 'Core'});
      await c.reworkDevelopmentDevice(
        device,
        article,
        p.target,
        build,
        (_) async => false,
        verifyOnly: true,
      );
      expect(backend.actions, isEmpty);
      expect(c.message, contains('matching USB device'));
      await c.reworkDevelopmentDevice(
        device,
        article,
        p.target,
        build,
        (_) async => false,
      );
      expect(backend.actions, ['prepare_core_rework']);
      backend.holdReply = Completer<void>();
      final expiring = c.reworkDevelopmentDevice(
        device,
        article,
        p.target,
        build,
        (_) async => true,
      );
      await t.pump();
      expect(backend.actions.last, 'hold_core_rework');
      await t.pump(WorkshopController.coreReworkApprovalWindow);
      await expiring;
      expect(c.message, contains('cancelled'));
      backend.holdReply!.complete();
      await t.pump();
      expect(backend.actions, [
        'prepare_core_rework',
        'prepare_core_rework',
        'hold_core_rework',
      ]);
      backend.holdReply = null;
      backend.deviceState = 'provisioned';
      backend.actions.removeRange(1, backend.actions.length);
      await c.reworkDevelopmentDevice(
        device,
        article,
        p.target,
        build,
        (_) async => true,
      );
      expect(backend.actions, [
        'prepare_core_rework',
        'prepare_core_rework',
        'hold_core_rework',
        'release_core_rework',
        'verify_core_rework_restart',
        'finish_core_rework',
      ]);
      expect(backend.owner, isNull);
      for (final verified in [false, true]) {
        backend.actions.clear();
        backend.owner = f.account;
        backend.deviceState = 'rework_pending';
        final pending = (await backend.load()).devices.single;
        backend.active = {
          'request_id': f.request,
          'source': build.source,
          'verified': verified,
          'released': true,
        };
        await c.reworkDevelopmentDevice(
          pending,
          article,
          p.target,
          build,
          (_) async => false,
          verifyOnly: true,
        );
        expect(backend.actions, [
          'active_core_rework',
          if (!verified) 'verify_core_rework_restart',
          'finish_core_rework',
        ]);
      }
      backend.deviceState = 'rework_pending';
      backend.owner = f.account;
      backend.active = {
        'request_id': f.request,
        'source': 'f' * 64,
        'verified': false,
        'released': false,
      };
      await c.reworkDevelopmentDevice(
        (await backend.load()).devices.single,
        article,
        p.target,
        build,
        (_) async => false,
      );
      expect(c.message, contains('firmware recorded'));
    },
  );

  testWidgets(
    'held D002 uses the original request and fresh registry eligibility',
    (t) async {
      c.dispose();
      final build = FirmwareBuild.fromJson({...p.buildJson(), 'role': 'Core'});
      final backend = ReworkUiGateway()
        ..reworkFixture = true
        ..owner = f.account
        ..serial = 'D000000000002'
        ..deviceState = 'rework_pending'
        ..active = {
          'request_id': f.request,
          'source': build.source,
          'verified': false,
          'released': false,
        };
      backend.backend
        ..role = 'Core'
        ..state = 'ready';
      gateway = backend;
      c = WorkshopController(
        gateway,
        base.Runner(),
        MemoryEvidence(),
        provisioner: ReworkUiRunner(legacyRecovery: true),
      );
      await base.signIn(c);
      final registry = await backend.load();
      var dialogs = 0;
      Future<void> resume() => c.reworkDevelopmentDevice(
        registry.devices.single,
        registry.articles.single,
        p.target,
        build,
        (_) async {
          dialogs++;
          return true;
        },
      );

      await resume();
      expect(c.message, contains('does not permit first-time D002 recovery'));
      expect(dialogs, 0);
      expect(backend.actions, ['active_core_rework', 'prepare_core_rework']);
      expect(backend.preparedRequestId, f.request);

      backend.actions.clear();
      backend.legacyRecoveryEligible = true;
      backend.active!['released'] = true;
      await resume();
      expect(c.message, contains('A reset release is already recorded'));
      expect(dialogs, 0);
      expect(backend.actions, ['active_core_rework']);

      backend.actions.clear();
      backend.active!['released'] = false;
      await resume();
      expect(dialogs, 1);
      expect(backend.actions, [
        'active_core_rework',
        'prepare_core_rework',
        'release_core_rework',
        'verify_core_rework_restart',
        'finish_core_rework',
      ]);
      expect(backend.preparedRequestId, f.request);
      expect(backend.sentEpochPages, ['88' * 32, '99' * 32]);
    },
  );

  testWidgets(
    'rework pending keeps the claim visible and pauses device actions',
    (t) async {
      configureDevelopmentReview();
      gateway.deviceState = 'rework_pending';
      await show(t);
      expect(find.text('Rework pending · Claimed'), findsOneWidget);
      expect(
        find.text(
          'This CORE is held for rework. Claim and setup delivery are paused.',
        ),
        findsOneWidget,
      );
      expect(find.text('Reveal private claim QR'), findsNothing);
      expect(find.text('Verify and provision'), findsNothing);
      expect(find.text('Danger Zone'), findsNothing);
    },
  );

  testWidgets(
    'LINK factory reset review uses the signed reader without retiring ownership',
    (t) async {
      c.dispose();
      final backend = ReworkUiGateway()
        ..reworkFixture = true
        ..owner = f.account;
      final runner = LinkReworkUiRunner();
      gateway = backend;
      c = WorkshopController(
        gateway,
        base.Runner(),
        MemoryEvidence(),
        provisioner: runner,
      );
      await show(t);
      await tap(t, 'Danger Zone');
      await tap(t, 'Rescan USB and reload builds');
      final selector = find.byType(DropdownButtonFormField<String>).last;
      await t.ensureVisible(selector);
      await t.tap(selector);
      await t.pumpAndSettle();
      await t.tap(find.text(FirmwareBuild.fromJson(p.buildJson()).label).last);
      await t.pumpAndSettle();
      await tap(t, 'Review LINK factory reset…');
      expect(find.text('LINK factory reset review'), findsOneWidget);
      expect(find.text('Next ownership generation 2'), findsOneWidget);
      expect(
        find.text('Review the Bluetooth bond and pairing cache.'),
        findsOneWidget,
      );
      expect(find.text('Confirm Factory Reset'), findsNothing);
      expect(runner.reviewed?['hardware'], p.hardware);
      expect(runner.reviewed?['public_key'], backend.fixtureKey);
      expect(backend.actions, isEmpty);
      expect(backend.owner, f.account);
      await tap(t, 'Done');
      runner.pageDigests = ['88' * 32, '99' * 32];
      await tap(t, 'Review LINK factory reset…');
      expect(
        find.text('Verified legacy ownership-generation pages'),
        findsOneWidget,
      );
      expect(find.text('88' * 32), findsOneWidget);
      expect(find.text('99' * 32), findsOneWidget);
      expect(find.text('Confirm Factory Reset'), findsNothing);
      expect(backend.actions, isEmpty);
      await tap(t, 'Done');
      final registry = await backend.load();
      final device = registry.devices.single;
      final article = registry.articles.single;
      expect(
        await c.reviewLinkRework(
          device,
          article,
          UsbTarget.fromJson(p.targetJson('bootloader')),
          p.build,
        ),
        isNull,
      );
      expect(c.message, contains('Select the claimed development LINK'));
      runner.nextGeneration = 1;
      expect(
        await c.reviewLinkRework(device, article, p.target, p.build),
        isNull,
      );
      expect(c.message, contains('did not match the selected device'));
      runner.nextGeneration = 2;
      runner.pageDigests = ['88' * 32];
      expect(
        await c.reviewLinkRework(device, article, p.target, p.build),
        isNull,
      );
      expect(c.message, contains('did not match the selected device'));
    },
  );

  testWidgets(
    'D001 LINK recovery holds and retires the claim after signed restart verification',
    (t) async {
      c.dispose();
      final backend = ReworkUiGateway()
        ..reworkFixture = true
        ..legacyRecoveryEligible = true
        ..owner = f.account;
      backend.backend
        ..role = 'Link'
        ..state = 'ready';
      gateway = backend;
      c = WorkshopController(
        gateway,
        base.Runner(),
        MemoryEvidence(),
        provisioner: LinkResetUiRunner(),
      );
      await base.signIn(c);
      final registry = await backend.load();
      final device = registry.devices.single,
          article = registry.articles.single;
      await c.reworkDevelopmentDevice(device, article, p.target, p.build, (
        review,
      ) async {
        expect(backend.actions, ['prepare_link_rework']);
        expect(review['epoch_pages'], ['88' * 32, '99' * 32]);
        return true;
      });
      expect(backend.actions, [
        'prepare_link_rework',
        'hold_link_rework',
        'release_link_rework',
        'verify_link_rework_restart',
        'finish_link_rework',
      ]);
      expect(backend.sentEpochPages, ['88' * 32, '99' * 32]);
      expect(backend.owner, isNull);
      expect(c.message, contains('LINK rework verified'));
    },
  );

  testWidgets(
    'healthy LINK reset accepts later generations and rejects stale phases',
    (t) async {
      c.dispose();
      final backend = ReworkUiGateway()
        ..reworkFixture = true
        ..serial = 'D000000000042'
        ..owner = f.account;
      backend.backend
        ..role = 'Link'
        ..state = 'ready';
      final runner = LinkResetUiRunner(legacyRecovery: false);
      gateway = backend;
      c = WorkshopController(
        gateway,
        base.Runner(),
        MemoryEvidence(),
        provisioner: runner,
      );
      await base.signIn(c);
      var approvals = 0;
      Future<void> run(int generation, int phase) async {
        final registry = await backend.load();
        runner.reviewOverrides = {
          'phase': phase,
          'ownership_epoch': generation,
        };
        await c.reworkDevelopmentDevice(
          registry.devices.single,
          registry.articles.single,
          p.target,
          p.build,
          (review) async {
            approvals++;
            expect(review['ownership_epoch'], generation);
            return true;
          },
        );
      }

      await run(3, 2);
      expect(c.message, contains('reset stage differs'));
      expect(approvals, 0);
      await run(3, 4);
      expect(c.message, contains('does not permit first-time D001 recovery'));
      expect(approvals, 0);
      for (final generation in [3, 4]) {
        backend.owner = f.account;
        backend.actions.clear();
        await run(generation, 1);
        expect(backend.actions, [
          'prepare_link_rework',
          'hold_link_rework',
          'release_link_rework',
          'verify_link_rework_restart',
          'finish_link_rework',
        ]);
        expect(backend.sentEpochPages, isNull);
        expect(backend.owner, isNull);
      }
      backend
        ..deviceState = 'rework_pending'
        ..owner = f.account
        ..active = {
          'request_id': f.request,
          'source': p.build.source,
          'released': true,
          'verified': false,
        };
      backend.actions.clear();
      await run(5, 1);
      expect(backend.actions, ['active_link_rework']);
      expect(approvals, 2);
      await run(5, 2);
      expect(approvals, 3);
      expect(backend.actions, [
        'active_link_rework',
        'active_link_rework',
        'release_link_rework',
        'verify_link_rework_restart',
        'finish_link_rework',
      ]);
      expect(backend.owner, isNull);
    },
  );

  testWidgets('D001 refuses incomplete evidence before retiring the claim', (
    t,
  ) async {
    for (final (action, review, result, message)
        in <(String?, Json, Json, String)>[
          ('prepare_link_rework', {}, {}, 'review challenge'),
          (null, {'review_token': 'bad'}, {}, 'rework review did not verify'),
          (null, {'identity_proof': null}, {}, 'identity proof is required'),
          ('hold_link_rework', {}, {}, 'did not hold'),
          (
            null,
            {},
            {'attempt_id': 'wrong'},
            'did not match the selected rework',
          ),
          (null, {}, {'restart': null}, 'Restart verification is pending'),
          ('verify_link_rework_restart', {}, {}, 'could not verify'),
          ('finish_link_rework', {}, {}, 'Registry confirmation is pending'),
        ]) {
      c.dispose();
      final backend = ReworkUiGateway()
        ..reworkFixture = true
        ..legacyRecoveryEligible = true
        ..owner = f.account;
      backend.backend
        ..role = 'Link'
        ..state = 'ready';
      if (action != null) backend.overrides[action] = {};
      final runner = LinkResetUiRunner()
        ..reviewOverrides = review
        ..resultOverrides = result;
      gateway = backend;
      c = WorkshopController(
        gateway,
        base.Runner(),
        MemoryEvidence(),
        provisioner: runner,
      );
      await base.signIn(c);
      final registry = await backend.load();
      await c.reworkDevelopmentDevice(
        registry.devices.single,
        registry.articles.single,
        p.target,
        p.build,
        (_) async => true,
      );
      expect(c.message, contains(message));
      expect(backend.owner, f.account);
      if (action != 'finish_link_rework') {
        expect(backend.actions, isNot(contains('finish_link_rework')));
      }
    }
  });

  for (final legacy in [false, true]) {
    testWidgets(
      'reset dialog requires typing the selected serial (recovery $legacy)',
      (t) async {
        c.dispose();
        final backend = ReworkUiGateway()
          ..reworkFixture = true
          ..owner = f.account;
        if (legacy) backend.serial = 'D000000000002';
        backend.backend
          ..role = 'Core'
          ..state = 'ready';
        gateway = backend;
        c = WorkshopController(
          gateway,
          base.Runner(),
          MemoryEvidence(),
          provisioner: ReworkUiRunner(legacyRecovery: legacy),
        );
        await base.signIn(c);
        final registry = await backend.load();
        await t.pumpWidget(
          MaterialApp(
            home: Scaffold(
              body: ListenableBuilder(
                listenable: c,
                builder: (context, _) => DeviceReworkPanel(
                  workshop: c,
                  device: registry.devices.single,
                  article: registry.articles.single,
                ),
              ),
            ),
          ),
        );
        await tap(t, 'Rescan USB and reload builds');
        expect(
          find.text('Connected CORE · ${p.target.hardware}'),
          findsOneWidget,
        );
        final selector = find.byType(DropdownButtonFormField<String>);
        await t.tap(selector);
        await t.pumpAndSettle();
        final build = FirmwareBuild.fromJson({
          ...p.buildJson(),
          'role': 'Core',
        });
        await t.tap(find.text(build.label).last);
        await t.pumpAndSettle();
        if (legacy) {
          await tap(t, 'Factory Reset');
          expect(find.byType(AlertDialog), findsNothing);
          expect(
            c.message,
            contains('does not permit first-time D002 recovery'),
          );
          expect(backend.actions, ['prepare_core_rework']);
          backend.actions.clear();
          backend.legacyRecoveryEligible = true;
        }
        await tap(t, 'Factory Reset');
        expect(
          find.text(
            legacy
                ? 'Confirm D002 ownership-generation recovery'
                : 'Confirm CORE factory reset',
          ),
          findsOneWidget,
        );
        if (legacy) expect(find.text('Page 1\n${'88' * 32}'), findsOneWidget);
        expect(
          find.text('${build.version} · ${build.source.substring(0, 8)}'),
          findsNWidgets(2),
        );
        expect(find.text('Erase installed peer storage.'), findsOneWidget);
        expect(find.text('Erase installed authority storage.'), findsOneWidget);
        expect(find.text('Erase setup report storage.'), findsOneWidget);
        expect(
          t.widget<AlertDialog>(find.byType(AlertDialog)).constraints!.maxWidth,
          560,
        );
        expect(backend.actions, ['prepare_core_rework']);
        final reset = find.widgetWithText(
          FilledButton,
          'Confirm Factory Reset',
        );
        await t.ensureVisible(find.byType(TextField));
        await t.enterText(find.byType(TextField), 'D000000000099');
        await t.pumpAndSettle();
        expect(t.widget<FilledButton>(reset).onPressed, isNull);
        await tap(t, 'Cancel');
        expect(backend.actions, ['prepare_core_rework']);
        if (legacy) {
          await tap(t, 'Factory Reset');
          await t.pump(WorkshopController.coreReworkApprovalWindow);
          await t.pumpAndSettle();
          expect(find.byType(AlertDialog), findsNothing);
          expect(c.message, contains('cancelled'));
          expect(backend.actions, [
            'prepare_core_rework',
            'prepare_core_rework',
          ]);
        }
        await tap(t, 'Factory Reset');
        await t.ensureVisible(find.byType(TextField));
        await t.enterText(find.byType(TextField), backend.serial);
        await t.pumpAndSettle();
        expect(t.widget<FilledButton>(reset).onPressed, isNotNull);
        await tap(t, 'Confirm Factory Reset');
        expect(backend.actions.last, 'finish_core_rework');
        expect(
          backend.sentEpochPages,
          legacy ? ['88' * 32, '99' * 32] : isNull,
        );
      },
    );
  }

  testWidgets('release CORE is excluded from the danger zone', (t) async {
    configureDevelopmentReview();
    gateway.serial = 'R000000000001';
    await show(t);
    expect(find.text('Danger Zone'), findsNothing);
    expect(
      await c.openDevelopmentCoreReview(
        c.registry!.devices.single,
        c.registry!.articles.single,
      ),
      isFalse,
    );
    expect(c.bench, isNull);
  });

  testWidgets(
    'review stops when the factory enrollment is outside development',
    (t) async {
      configureDevelopmentReview();
      gateway.environment = 'production';
      await show(t);
      await tap(t, 'Danger Zone');
      await tap(t, 'Inspect CORE setup…');
      expect(find.text('Workspace / Provisioning'), findsOneWidget);
      expect(c.message, contains('development factory identity'));
      expect(c.bench!.report, isNull);
    },
  );

  testWidgets('review requires a qualified CORE inspection', (t) async {
    configureDevelopmentReview(withGuide: false);
    await show(t);
    await tap(t, 'Danger Zone');
    await tap(t, 'Inspect CORE setup…');
    expect(find.text('Workspace / Provisioning'), findsOneWidget);
    expect(c.message, contains('qualified CORE storage inspection'));
    expect(c.bench!.report, isNull);
  });

  testWidgets('review preserves an active bench attempt', (t) async {
    final store = configureDevelopmentReview();
    await show(t);
    await c.enterBench();
    final session = c.bench!;
    session.selectDefinition(session.peerInspectionDefinition!);
    await session.start(
      c.registry!.devices.single,
      c.registry!.articles.single,
    );
    final existing = session.report;
    await t.pump();
    await tap(t, 'Danger Zone');
    await tap(t, 'Inspect CORE setup…');
    expect(c.message, contains('Finish the current Test bench attempt'));
    expect(identical(session.report, existing), isTrue);
    expect(store.records, hasLength(1));
  });

  testWidgets(
    'explicit issue, Ready refresh, private reveal/raw copy and Hide use the real panel',
    (t) async {
      await show(t);
      expect(find.text('Factory credential not issued'), findsOneWidget);
      expect(find.byType(QrImageView), findsNothing);
      await tap(t, 'Issue factory credential and claim code');
      expect(gateway.backend.issues, 1);
      expect(
        find.text('Factory credential issued · claim QR ready'),
        findsOneWidget,
      );
      expect(find.byType(QrImageView), findsNothing);
      await tap(t, 'Reveal private claim QR');
      expect(gateway.backend.reveals, 1);
      expect(find.byType(QrImageView), findsOneWidget);
      await tap(t, 'Raw claim payload');
      expect(find.text(f.qrRow()['text'] as String), findsOneWidget);
      await tap(t, 'Hide QR');
      expect(find.byType(QrImageView), findsNothing);
      expect(find.text(f.qrRow()['text'] as String), findsNothing);
      await tap(t, 'Refresh claim-code status');
      expect(gateway.backend.statuses, greaterThan(1));
    },
  );
  testWidgets(
    'no proof blocks issuance; unavailable status, pending and sign-in recovery are clear',
    (t) async {
      gateway.hasProof = false;
      await show(t);
      expect(
        t
            .widget<FilledButton>(
              find.widgetWithText(
                FilledButton,
                'Issue factory credential and claim code',
              ),
            )
            .onPressed,
        isNull,
      );
      expect(find.textContaining('confirmed USB proof'), findsOneWidget);
      gateway.backend.failure = const FactoryFailure();
      await tap(t, 'Refresh claim-code status');
      expect(
        find.textContaining('Could not complete this request'),
        findsOneWidget,
      );
      gateway.backend.failure = null;
      gateway.backend.state = 'pending';
      await tap(t, 'Refresh claim-code status');
      expect(find.text('Factory enrollment pending'), findsOneWidget);
      await tap(t, 'Sign in again');
      expect(c.access, Access.signedOut);
      expect(find.text('Send sign-in link'), findsOneWidget);
      expect(gateway.backend.reveals, 0);
    },
  );
  testWidgets(
    'cancel/late response, account change, lifecycle and navigation hide private state',
    (t) async {
      gateway.backend.state = 'ready';
      await show(t);
      gateway.backend.holdReveal = Completer();
      await t.ensureVisible(find.text('Reveal private claim QR'));
      await t.tap(find.text('Reveal private claim QR'));
      await t.pump();
      await t.ensureVisible(find.text('Cancel'));
      await t.tap(find.text('Cancel'));
      await t.pump();
      gateway.backend.holdReveal!.complete(f.qrRow()['text'] as String);
      await t.pumpAndSettle();
      expect(find.byType(QrImageView), findsNothing);
      gateway.backend.holdReveal = null;
      await tap(t, 'Reveal private claim QR');
      expect(find.byType(QrImageView), findsOneWidget);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await t.pump();
      expect(find.byType(QrImageView), findsNothing);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tap(t, 'Reveal private claim QR');
      await t.tap(find.text('Articles'));
      await t.pumpAndSettle();
      expect(find.byType(QrImageView), findsNothing);
      await t.tap(find.text('Provisioning'));
      await t.pumpAndSettle();
      expect(find.byType(QrImageView), findsNothing);
      await tap(t, 'Reveal private claim QR');
      await c.signOut();
      await t.pumpAndSettle();
      expect(find.byType(QrImageView), findsNothing);
    },
  );
  testWidgets(
    'claimed CORE remains revealable, retired device is not issuable; narrow layout fits',
    (t) async {
      gateway.backend.role = 'Core';
      gateway.backend.state = 'ready';
      gateway.owner = f.account;
      await show(t, size: const Size(850, 1100), scale: 1.6);
      expect(
        find.text('Issue factory credential and claim code'),
        findsNothing,
      );
      await tap(t, 'Reveal private claim QR');
      expect(find.byType(QrImageView), findsOneWidget);
      expect(t.takeException(), isNull);
      gateway.deviceState = 'retired';
      await c.refresh();
      await t.pumpAndSettle();
      expect(find.byType(QrImageView), findsNothing);
      expect(
        find.textContaining('Factory issuance is available'),
        findsOneWidget,
      );
      expect(find.text('Reveal private claim QR'), findsNothing);
    },
  );
  testWidgets(
    'selected device distinguishes its recorded firmware from the USB-verified build',
    (t) async {
      gateway.reworkFixture = true;
      gateway.recordedFirmwareVersion = '0.3.9';
      gateway.recordedFirmwareSource = 'b' * 64;
      final runner = p.SetupRunner();
      c.dispose();
      final build = p.buildJson();
      c = WorkshopController(
        gateway,
        base.Runner(),
        MemoryEvidence(),
        provisioner: runner,
        readFirmwareProof: (account, selection) async {
          expect(selection['public_key'], gateway.fixtureKey);
          expect(selection['device_id'], f.unit().id);
          return {'build': build['source']};
        },
      );
      await show(t);
      expect(find.text('Last recorded firmware'), findsOneWidget);
      expect(find.text('0.3.9 · bbbbbbbb'), findsOneWidget);
      await tap(t, 'Refresh USB and firmware');
      expect(find.text('Firmware verified over USB'), findsOneWidget);
      expect(
        find.text(
          '${build['version']} · ${(build['source'] as String).substring(0, 8)}',
        ),
        findsOneWidget,
      );
      runner.absent = true;
      await tap(t, 'Refresh USB and firmware');
      expect(find.text('Last recorded firmware'), findsOneWidget);
      expect(find.text('0.3.9 · bbbbbbbb'), findsOneWidget);
    },
  );

  for (final dark in [false, true]) {
    testWidgets('synthetic factory QR ${dark ? 'dark' : 'light'} visual', (
      t,
    ) async {
      gateway.backend.state = 'ready';
      gateway.backend.role = dark ? 'Core' : 'Link';
      await show(t, size: const Size(1300, 1500));
      if (dark) await tap(t, 'Dark mode');
      await tap(t, 'Reveal private claim QR');
      await t.ensureVisible(find.text('Raw claim payload'));
      await t.pumpAndSettle();
      await expectLater(
        find.byType(WorkshopApp),
        matchesGoldenFile('goldens/factory-qr-${dark ? 'dark' : 'light'}.png'),
      );
    }, tags: 'golden');
  }
}
