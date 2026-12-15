import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:octatrace_workshop/domain/bench_definition.dart';
import 'package:octatrace_workshop/domain/bench_session.dart';
import 'package:octatrace_workshop/domain/factory_enrollment.dart';
import 'package:octatrace_workshop/domain/ports.dart';
import 'package:octatrace_workshop/domain/provisioning.dart';
import 'package:octatrace_workshop/domain/registry.dart';
import 'package:octatrace_workshop/services/provisioning_runner.dart';

import 'provisioning_test.dart' as usb;
import 'widget_test.dart' as fixtures;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  late BenchDefinition definition;
  late String snapshot;
  setUp(() async {
    snapshot = await rootBundle.loadString(BenchDefinition.asset);
    definition = BenchDefinition.fromSnapshot(snapshot);
  });

  final firmwareRoot = Platform.environment['WORKSHOP_FIRMWARE_ROOT'] ?? '';
  test(
    'first-setup adapter requires the pinned image and forwards the one review',
    () async {
      final root = await Directory.systemTemp.createTemp('first-setup-runner-');
      addTearDown(() => root.delete(recursive: true));
      for (final lock in [
        'usb-provisioning.lock.json',
        'control-storage.lock.json',
      ]) {
        await File('vendor/$lock').copy('${root.path}/$lock');
      }
      const pins = {
        ...ProcessProvisioningRunner.pins,
        ...ProcessProvisioningRunner.controlPins,
        'tools/first_setup.py':
            '99369b560397a18fd5698757d1cef3ee1f648d62a49869e4ae8be749a4f16671',
        'contracts/first-setup/v1.json':
            'df23a9908d25da1c553f422cc160e1fb3d98d094138f5dfc646e6b66227fa3c7',
        'tools/report_activation.py':
            'ca5bf0cdb7344aae21c2e650b876d54ff09d42fb8c6456736daa28b09e173e7f',
        'contracts/first-setup/report-activation-v1.json':
            '65229107bd038ea381a9c352f557d82232d87bc116f5242f760b61c9febbb400',
      };
      final manifest = File(
        '${root.path}/build/firmware/link/${'a' * 64}/manifest.json',
      );
      await manifest.parent.create(recursive: true);
      final selection = {'role': 'Link', 'source': 'a' * 64};
      final review = {'review_token': 'b' * 64, 'review': 'c' * 596};
      final result = {
        'attempt_id': usb.requestId,
        'cancelled': true,
        'passed': false,
      };
      var launches = 0;
      var script = 'first_setup';
      var denied = false;
      final runner = ProcessProvisioningRunner(
        root.path,
        root,
        fileDigest: (file) async =>
            pins[file.path.substring(root.path.length + 1)]!,
        startProcess: (_, args) {
          launches++;
          expect(args, [
            '-B',
            '${root.path}/tools/$script.py',
            '--evidence-root',
            '${root.path}/${fixtures.actor}/usb',
          ]);
          if (denied) {
            return Process.start('/usr/bin/python3', [
              '-c',
              'raise SystemExit(1)',
            ]);
          }
          return Process.start('/usr/bin/python3', [
            '-c',
            'import json, sys\n'
                'assert json.loads(sys.stdin.readline()) == json.loads(sys.argv[1])\n'
                'print(sys.argv[2], flush=True)\n'
                'assert json.loads(sys.stdin.readline()) == json.loads(sys.argv[3])\n'
                'print(sys.argv[4], flush=True)\n',
            jsonEncode({'selection': selection, 'attempt_id': usb.requestId}),
            jsonEncode({'event': 'review', 'data': review}),
            jsonEncode({
              'confirm': false,
              'review_token': review['review_token'],
            }),
            jsonEncode({'event': 'result', 'data': result}),
          ]);
        },
      );
      Future<Json> confirm(Json value) async {
        expect(value, review);
        return {'confirm': false, 'review_token': value['review_token']};
      }

      await expectLater(
        runner.initializeFirstSetup(
          fixtures.actor,
          {...selection, 'role': 'unknown'},
          usb.requestId,
          confirm,
        ),
        throwsA(isA<ProvisioningFailure>()),
      );
      for (final data in [
        <String, Object>{},
        {
          'source_files': {'tools/first_setup.py': 'changed'},
        },
      ]) {
        await manifest.writeAsString(jsonEncode(data));
        await expectLater(
          runner.initializeFirstSetup(
            fixtures.actor,
            selection,
            usb.requestId,
            confirm,
          ),
          throwsA(isA<ProvisioningFailure>()),
        );
      }
      expect(launches, 0);
      await manifest.writeAsString(jsonEncode({'source_files': pins}));
      expect(
        await runner.initializeFirstSetup(
          fixtures.actor,
          selection,
          usb.requestId,
          confirm,
        ),
        result,
      );
      expect(launches, 1);
      final oldPins = {...pins}..remove('tools/report_activation.py');
      await manifest.writeAsString(jsonEncode({'source_files': oldPins}));
      await expectLater(
        runner.initializeFirstSetup(
          fixtures.actor,
          selection,
          usb.requestId,
          confirm,
          reports: true,
        ),
        throwsA(isA<ProvisioningFailure>()),
      );
      expect(launches, 1);
      await manifest.writeAsString(jsonEncode({'source_files': pins}));
      script = 'report_activation';
      expect(
        await runner.initializeFirstSetup(
          fixtures.actor,
          selection,
          usb.requestId,
          confirm,
          reports: true,
        ),
        result,
      );
      expect(launches, 2);
      denied = true;
      await expectLater(
        runner.initializeFirstSetup(
          fixtures.actor,
          selection,
          usb.requestId,
          confirm,
          reports: true,
        ),
        throwsA(
          isA<ProvisioningFailure>().having(
            (failure) => failure.message,
            'message',
            contains('check storage before retrying in normal USB mode'),
          ),
        ),
      );
      expect(launches, 3);
    },
  );

  test(
    'factory, CORE readback and installation pins match the firmware checkout',
    () async {
      for (final asset in [
        BenchDefinition.factoryAuthorityAsset,
        BenchDefinition.coreSetupReadbackAsset,
        BenchDefinition.installationV6Asset,
      ]) {
        final guide = BenchDefinition.fromSnapshot(
          await rootBundle.loadString(asset),
        );
        for (final pin in guide.runnerFiles.entries) {
          final file = File('$firmwareRoot/${pin.key}');
          expect(await file.exists(), isTrue, reason: 'Missing ${pin.key}');
          expect(
            sha256.convert(await file.readAsBytes()).toString(),
            pin.value,
            reason: '$asset: runner pin changed for ${pin.key}',
          );
        }
      }
    },
    skip: firmwareRoot.isEmpty ? 'Set WORKSHOP_FIRMWARE_ROOT.' : false,
  );

  test(
    'update identity preserves the earlier guide and checks reset pages',
    () async {
      final previous = BenchDefinition.fromSnapshot(
        await rootBundle.loadString('assets/bench/update-identity.v1.json'),
      );
      final current = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(BenchDefinition.updateIdentityAsset),
      );
      expect(previous.guide['revision'], 1);
      expect(current.guide['revision'], 4);
      expect(current.runnerFiles, contains('tools/core_rework_layout.py'));
      expect(current.runnerFiles, contains('tools/peer_layout_manifest.py'));
    },
  );

  test('update identity pins match the firmware checkout', () async {
    final guide = BenchDefinition.fromSnapshot(
      await rootBundle.loadString(BenchDefinition.updateIdentityAsset),
    );
    for (final pin in guide.runnerFiles.entries) {
      final file = File('$firmwareRoot/${pin.key}');
      expect(
        sha256.convert(await file.readAsBytes()).toString(),
        pin.value,
        reason: 'Update identity runner pin changed for ${pin.key}',
      );
    }
  }, skip: firmwareRoot.isEmpty ? 'Set WORKSHOP_FIRMWARE_ROOT.' : false);

  test(
    'records from before the CORE polling change retain their original pins',
    () async {
      for (final entry in {
        'assets/bench/update-identity.v3.json': 3,
        'assets/bench/c883-factory-authority-inspection.v4.json': 4,
        'assets/bench/c8851-core-setup-readback.v2.json': 2,
        BenchDefinition.installationV5Asset: 5,
      }.entries) {
        final old = BenchDefinition.fromSnapshot(
          await rootBundle.loadString(entry.key),
        );
        expect(old.guide['revision'], entry.value);
        expect(old.isFactoryAuthorityInspection, entry.value == 4);
        expect(old.observesCoreSetup, entry.value == 2);
        expect(
          old.runnerFiles['tools/bench.py'],
          '7ca5b24e2b894a73b892602e7a48009606d766bc049f57dd6c58aaeea915662c',
        );
        expect(
          old.runnerFiles['tools/provision.py'],
          '252b49a69d2cdcb95d74520c4149a4ba3126f81589b0bf2054eada0c02a29c77',
        );
      }
    },
  );

  test(
    'Build 77 inspection, identity and installation records still open',
    () async {
      for (final entry in {
        'assets/bench/update-identity.v2.json': 2,
        'assets/bench/c883-factory-authority-inspection.v3.json': 3,
        BenchDefinition.installationV4Asset: 4,
      }.entries) {
        final snapshot = BenchDefinition.fromSnapshot(
          await rootBundle.loadString(entry.key),
        );
        expect(snapshot.guide['revision'], entry.value);
        expect(snapshot.isFactoryAuthorityInspection, entry.value == 3);
      }
    },
  );

  test(
    'inspection and installation pin the same regular T114 builds',
    () async {
      final guide = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(BenchDefinition.installationV6Asset),
      );
      expect(guide.guide['key'], 'c823-credential-installation-device');
      expect(guide.guide['revision'], 6);
      final current = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(BenchDefinition.factoryAuthorityAsset),
      );
      expect(current.guide['revision'], 5);
      expect(current.isFactoryAuthorityInspection, isTrue);
      expect(current.builds, guide.builds);
      final readback = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(BenchDefinition.coreSetupReadbackAsset),
      );
      expect(readback.guide['revision'], 3);
      expect(readback.observesCoreSetup, isTrue);
      expect(
        readback.builds.single,
        guide.builds.singleWhere((b) => b.role == 'Core'),
      );
      expect(
        readback.guide['steps'][3]['action'],
        contains('Poll immediately'),
      );
      for (final file in [
        'tools/authority_inspection.py',
        'tools/bench.py',
        'tools/provision.py',
      ]) {
        expect(readback.runnerFiles[file], isNotNull);
        expect(readback.runnerFiles[file], current.runnerFiles[file]);
      }
      final previous = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(
          'assets/bench/c883-factory-authority-inspection.v2.json',
        ),
      );
      expect(previous.isFactoryAuthorityInspection, isTrue);
      expect(previous.guide['revision'], 2);
      expect(guide.checksCredentialAfterRestart, isTrue);
      expect(guide.builds.map((build) => build.role), ['Link', 'Core']);
      expect(guide.builds.map((build) => build.version).toSet(), {'0.4.3'});
      expect(guide.builds.map((build) => build.source).toSet(), {
        '1e70c213d5415b7ed26201e32e0986e43d90358564e63c2c077d99765d7f0717',
      });
      expect(guide.builds.map((build) => build.artifact), [
        'e3dea8fb56b3a656d67fb4e4cd62510591a3899e47fdf08a991fcf0f5c5e7736',
        'e35f9d96fd79140fef2aa506dfc22af72f958575bd8e4402dea793624aad7404',
      ]);
    },
  );

  test(
    'credential installation revision 3 selects both C8.8 role images',
    () async {
      final guide = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(BenchDefinition.installationV3Asset),
      );
      expect(guide.guide['key'], 'c823-credential-installation-device');
      expect(guide.guide['revision'], 3);
      expect(guide.builds.map((build) => build.role), ['Link', 'Core']);
      expect(guide.builds.map((build) => build.version).toSet(), {'0.4.1'});
      expect(guide.builds.map((build) => build.source).toSet(), {
        'd4d789d5384dcf5195ed914ff2f9fb52f704f8c1b8cbb7518a6653557e7471ad',
      });
    },
  );

  test(
    'restart revisions preserve legacy snapshots and pin qualified builds',
    () async {
      for (final name in [
        'credential-readiness',
        'credential-installation',
        'credential-intent-stop',
        'credential-preparation',
      ]) {
        final old = BenchDefinition.fromSnapshot(
          await rootBundle.loadString('assets/bench/$name.v1.json'),
        );
        final current = BenchDefinition.fromSnapshot(
          await rootBundle.loadString('assets/bench/$name.v2.json'),
        );
        expect(old.guide['revision'], 1);
        expect(current.guide['revision'], 2);
        expect(current.guide['key'], old.guide['key']);
        expect(current.guide['steps'][4]['evaluation'], 'automatic');
        expect(current.builds.map((b) => b.source).toSet(), {
          '44313723afe279f590d2bd235b1c9e6a200d82a537b720e9a1ca2d296c588706',
        });
        expect(
          current.builds.first.artifact,
          'd87b0bba1341e53a3ddf99d6865f5948a2e2d2415b8a60be32b03536bf290243',
        );
        expect(
          current.builds.last.artifact,
          'dbac837b40efb1748f5268a92316f9eb717d85075af2737ba836ac499c646c4a',
        );
        expect(
          () => BenchDefinition.fromSnapshot('${current.snapshot} '),
          throwsFormatException,
        );
      }
    },
  );

  ProvisionedIdentityRead admit(
    BenchBuild build, {
    Json device = const {},
    Json article = const {},
    Json target = const {},
    BenchDefinition? guide,
  }) {
    return (guide ?? definition).admit(
      device: DeviceRecord.fromJson({
        'id': fixtures.device,
        'serial': 'D000000000123',
        'article_revision_id': fixtures.revision,
        'provisioning_state': 'provisioned',
        'hardware_uid': usb.hardware,
        'owner_user_id': build.role == 'Core' ? fixtures.other : null,
        ...device,
      }),
      article: ArticleRevision.fromJson({
        'id': fixtures.revision,
        'article_id': fixtures.other,
        'code': 'TEST',
        'name': 'Board',
        'role': build.role,
        'revision': 1,
        'case_version': 'A',
        'parts': [],
        ...article,
      }),
      target: UsbTarget.fromJson({...usb.targetJson(), ...target}),
      build: build,
    );
  }

  for (final recovery in [false, true]) {
    test('paired runner binds proofs, resources and retirement, recovery=$recovery', () async {
      final guide = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(
          recovery
              ? BenchDefinition.recoveryAsset
              : BenchDefinition.pairedAsset,
        ),
      );
      final root = await Directory.systemTemp.createTemp('pair-contract-');
      addTearDown(() => root.delete(recursive: true));
      for (final name in [
        'usb-provisioning.lock.json',
        'control-storage.lock.json',
      ]) {
        await File('vendor/$name').copy('${root.path}/$name');
      }
      final pins = {
        ...ProcessProvisioningRunner.pins,
        ...ProcessProvisioningRunner.controlPins,
        ...guide.runnerFiles,
      };
      final peers = {
        for (final build in guide.builds)
          build.role: (
            read: admit(
              build,
              guide: guide,
              device: {
                'hardware_uid': build.role == 'Link'
                    ? usb.hardware
                    : '1234567800000002',
              },
              target: {
                'hardware': build.role == 'Link'
                    ? usb.hardware
                    : '1234567800000002',
              },
            ),
            publicKey: '04${'11' * 64}',
          ),
      };
      const attempt = 'a4000000-0000-4000-8456-000000000001';
      final procedure = recovery
          ? 'c83-temporary-recovery.v1'
          : 'c83-permanent-peer-handshake.v1';
      List<Json> records() {
        final list = <Json>[
          {
            'start': {
              'attempt': attempt,
              'definition': procedure,
              'carrier': 'supervised_usb',
              'identity': recovery ? 'temporary_test' : 'provisioned_permanent',
              'pair_sha256': guide.guide['pair_sha256'],
            },
          },
        ];
        var order = 0;
        for (final entry in peers.entries) {
          final role = entry.key, read = entry.value.read;
          final ident = {
            'role': role,
            'hardware': read.device.hardwareUid,
            'boot': '22' * 16,
            'build': read.build.source,
          };
          final proof = {
            ...ident,
            'state': 'ready',
            'busy': false,
            'failed': false,
            'device_id': read.device.id,
            'serial': read.device.serial,
            'article_id': read.article.articleId,
            'article_revision_id': read.article.id,
            'public_key': entry.value.publicKey,
            'signature': '44' * 64,
          };
          final sample = {
            ...ident,
            'generation': 1,
            'accepted': true,
            'busy': false,
            'ticket': 0,
          };
          final begin = list.length;
          list.addAll([
            {
              'role': role,
              'before_proof': {
                ...proof,
                'challenge': (++order).toString() * 64,
              },
            },
            {
              'role': role,
              'operation': 'done',
              'status': {...sample, 'state': 'confirmed'},
            },
            {
              'role': role,
              'resources': {
                ...ident,
                'type': 'c83_resources',
                'generation': 1,
                'heap_fault': false,
              },
            },
            {
              'role': role,
              'operation': 'cancel',
              'status': {...sample, 'state': 'cancelled'},
            },
            {
              'role': role,
              'after_proof': {...proof, 'challenge': (++order).toString() * 64},
            },
            {
              'role': role,
              'handshake': 'confirmed',
              'attempt': attempt,
              'definition': procedure,
              'generation': 1,
              'source': read.build.source,
              'artifact': read.build.artifact,
            },
          ]);
          if (recovery) {
            final digest = benchHash('synthetic public events');
            final encoded = base64Encode(
              zlib.encode(utf8.encode('synthetic public events')),
            );
            final finalProofs = list.sublist(begin + 4);
            list.removeRange(begin + 1, list.length);
            final labels = [
              'entropy',
              'deadline',
              'continuity',
              for (final r in ['Link', 'Core']) ...[
                '$r-cancel-stale',
                '$r-slots',
                '$r-signing',
              ],
            ];
            Json memory(int gen) => {
              ...ident,
              'type': 'c83_resources',
              'generation': gen,
              'heap_fault': false,
              'usb_free': 2200,
              'worker_free': 4096,
              'radio_reads': 4,
              'flash_reads': 4,
            };
            Json status(int gen) => {
              ...ident,
              'generation': gen,
              'state': 'cancelled',
              'ticket': 0,
              'fault': 0,
              'accepted': true,
              'busy': false,
              'cleaned': true,
              'temporary': true,
            };
            var gen = 1;
            for (final label in labels) {
              final own = label.startsWith('$role-');
              final shared = [
                'entropy',
                'deadline',
                'continuity',
              ].contains(label);
              final name = shared
                  ? label
                  : label.substring(label.indexOf('-') + 1);
              if (own || shared) {
                final cancel = name == 'cancel-stale';
                final sample = {
                  ...status(gen),
                  'state': cancel ? 'cancelled' : 'failed',
                  'accepted': cancel,
                  'fault': cancel
                      ? 0
                      : ({
                          'entropy': 1,
                          'slots': 2,
                          'signing': 3,
                          'deadline': 4,
                          'continuity': 5,
                        }[name]),
                };
                list.add({
                  'role': role,
                  'case': cancel ? 'cancel' : name,
                  'generation': gen,
                  'status': sample,
                  'resources': memory(gen),
                  if (cancel) 'borrowed_ticket': 7,
                });
                if (cancel) {
                  list.add({
                    'role': role,
                    'case': 'stale',
                    'generation': gen + 1,
                    'old_generation': gen,
                    'old_ticket': 7,
                    'status': {
                      ...status(gen + 1),
                      'state': 'active',
                      'ticket': 8,
                    },
                  });
                }
              }
              gen++;
              list.add({
                'role': role,
                'recovered_after': label,
                'attempt':
                    'a4000000-0000-4000-8456-${gen.toString().padLeft(12, '0')}',
                'generation': gen,
                'flights': [1, 2, 3, 4, 5, 6, 7, 8],
                'retirement': status(gen),
                'radio_cooldown_refused': {...status(gen), 'state': 'active'},
                'resources': memory(gen),
                'observations_sha256': digest,
              });
              gen++;
            }
            list.add({
              'role': role,
              'trace': {
                'encoding': 'zlib-base64-ndjson',
                'bytes': 23,
                'content': encoded,
                'sha256': digest,
              },
            });
            list.add({'role': role, 'resources': memory(gen - 1)});
            finalProofs.last['generation'] = gen - 1;
            list.addAll(finalProofs);
          }
        }
        return list;
      }

      var rows = records();
      final runner = ProcessProvisioningRunner(
        root.path,
        root,
        fileDigest: (f) async => pins[f.path.substring(root.path.length + 1)]!,
        startProcess: (p, args) {
          expect(args, [
            '-B',
            '${root.path}/tools/${recovery ? 'connection_recovery.py' : 'connection_bench.py'}',
          ]);
          return Process.start('/usr/bin/python3', [
            '-c',
            'import sys; sys.stdin.read(); print(sys.argv[1])',
            rows.map(jsonEncode).join('\n'),
          ]);
        },
      );
      final passed = await runner.readPairedHandshake(fixtures.actor, peers);
      expect(passed.keys, containsAll(['Link', 'Core']));
      expect(
        passed['Link']!['exchange_sha256'],
        passed['Core']!['exchange_sha256'],
      );
      for (final change in <void Function(List<Json>)>[
        (r) => r.clear(),
        (r) => r[0]['start']['carrier'] = 'other',
        (r) => r.last['attempt'] = 'other',
        if (!recovery) ...[
          (r) => r[5]['after_proof']['boot'] = '33' * 16,
          (r) => r[5]['after_proof']['challenge'] =
              r[1]['before_proof']['challenge'],
          (r) => r[3]['resources']['role'] = 'Core',
          (r) => r[2]['status']['generation'] = 2,
          (r) => r[2]['status']['state'] = 'active',
        ] else ...[
          (r) => r.firstWhere((v) => v['case'] == 'entropy')['case'] = 'other',
          (r) =>
              r.firstWhere((v) => v['case'] == 'deadline')['status']['busy'] =
                  true,
          (r) => r.firstWhere(
            (v) => v['case'] == 'continuity',
          )['status']['accepted'] = true,
          (r) => r.firstWhere((v) => v['case'] == 'stale')['status']['state'] =
              'cancelled',
          (r) => r.firstWhere(
            (v) => v.length == 2 && v.containsKey('resources'),
          )['resources']['worker_free'] = 4095,
          (r) => r.firstWhere((v) => v['trace'] != null)['trace']['bytes'] = 24,
          (r) =>
              r.firstWhere((v) => v['case'] == 'slots')['status']['fault'] = 1,
          (r) => r.firstWhere((v) => v['case'] == 'stale')['old_ticket'] = 8,
          (r) =>
              r.firstWhere((v) => v['case'] == 'signing')['status']['cleaned'] =
                  false,
          (r) => r.firstWhere(
            (v) => v['recovered_after'] == 'entropy',
          )['resources']['usb_free'] = 2047,
          (r) => r.firstWhere((v) => v['trace'] != null)['trace']['bytes'] = 1,
          (r) => r.firstWhere((v) => v['trace'] != null)['trace']['sha256'] =
              '0' * 64,
          (r) => r.firstWhere(
            (v) => v['role'] == 'Core' && v['recovered_after'] == 'Core-slots',
          )['attempt'] = 'different',
        ],
      ]) {
        rows = records();
        change(rows);
        await expectLater(
          runner.readPairedHandshake(fixtures.actor, peers),
          throwsA(anything),
        );
      }
      await expectLater(
        runner.readPairedHandshake(fixtures.actor, {'Link': peers['Link']!}),
        throwsA(anything),
      );
      await expectLater(
        runner.execute(account: fixtures.actor, command: 'connection-bench'),
        throwsA(anything),
      );
    });
  }

  test('firmware-update proof uses the pinned adapter and rejects changed bindings', () async {
    final inspection = BenchDefinition.fromSnapshot(
      await rootBundle.loadString(BenchDefinition.inspectionV2Asset),
    );
    final hostGuide = jsonDecode(
      await rootBundle.loadString(
        'assets/bench/firmware-host-regression.v12.json',
      ),
    ) as Json;
    expect(
      inspection.runnerFiles['tools/provision_platform.py'],
      hostGuide['runner_pins']['tools/provision_platform.py'],
    );
    final root = await Directory.systemTemp.createTemp(
      'update-proof-contract-',
    );
    addTearDown(() => root.delete(recursive: true));
    for (final lock in [
      'usb-provisioning.lock.json',
      'control-storage.lock.json',
    ]) {
      await File('vendor/$lock').copy('${root.path}/$lock');
    }
    final pins = {
      ...ProcessProvisioningRunner.pins,
      ...ProcessProvisioningRunner.controlPins,
      ...inspection.runnerFiles,
    };
    final program = await rootBundle.loadString(
      'assets/bench/claimed_update_proof.py',
    );
    final selection = <String, dynamic>{
      'role': 'Core',
      'device_id': fixtures.device,
      'serial': 'D000000000123',
      'article_id': fixtures.other,
      'article_revision_id': fixtures.revision,
      'hardware': usb.hardware,
      'source': inspection.builds.last.source,
      'public_key': '04${'11' * 64}',
    };
    final valid = <String, dynamic>{
      ...selection,
      'build': selection['source'],
      'state': 'ready',
      'busy': false,
      'failed': false,
      'boot': '22' * 16,
      'challenge': '33' * 32,
      'signature': '44' * 64,
    };
    var returned = valid;
    final runner = ProcessProvisioningRunner(
      root.path,
      root,
      updateProofProgram: program,
      fileDigest: (file) async =>
          pins[file.path.substring(root.path.length + 1)]!,
      startProcess: (path, args) {
        expect(args[0], '-B');
        expect(args[1], '-c');
        expect(args[2], program);
        return Process.start('/usr/bin/python3', [
          '-c',
          'import sys; sys.stdin.read(); print(sys.argv[1])',
          jsonEncode({'proof': returned}),
        ]);
      },
    );
    expect(
      await runner.proveUpdateIdentity(fixtures.actor, selection, inspection),
      valid,
    );
    expect(
      await runner.proveUpdateIdentity(fixtures.actor, {
        ...selection,
        'source': null,
        'challenge': valid['challenge'],
      }, inspection),
      valid,
    );
    await expectLater(
      runner.proveUpdateIdentity(fixtures.actor, {
        ...selection,
        'challenge': '99' * 32,
      }, inspection),
      throwsA(isA<ProvisioningFailure>()),
    );
    for (final change in [
      {'state': 'fault'},
      {'busy': true},
      {'failed': true},
      {'role': 'Link'},
      {'build': '00' * 32},
      {'hardware': '00' * 8},
      {'public_key': '04${'22' * 64}'},
      {'device_id': fixtures.other},
      {'serial': 'D000000000124'},
      {'article_id': fixtures.device},
      {'article_revision_id': fixtures.device},
      {'boot': 'bad'},
      {'challenge': 'bad'},
      {'signature': 'bad'},
    ]) {
      returned = {...valid, ...change};
      await expectLater(
        runner.proveUpdateIdentity(fixtures.actor, selection, inspection),
        throwsA(isA<ProvisioningFailure>()),
      );
    }
    final altered = ProcessProvisioningRunner(
      root.path,
      root,
      updateProofProgram: 'modified',
    );
    await expectLater(
      altered.proveUpdateIdentity(fixtures.actor, selection, inspection),
      throwsFormatException,
    );
  });

  test('inspection process is pinned and receives only the selected public binding', () async {
    final inspection = BenchDefinition.fromSnapshot(
      await rootBundle.loadString(BenchDefinition.inspectionAsset),
    );
    final root = await Directory.systemTemp.createTemp('inspection-contract-');
    addTearDown(() => root.delete(recursive: true));
    for (final lock in [
      'usb-provisioning.lock.json',
      'control-storage.lock.json',
    ]) {
      await File('vendor/$lock').copy('${root.path}/$lock');
    }
    final pins = {
      ...ProcessProvisioningRunner.pins,
      ...ProcessProvisioningRunner.controlPins,
      ...inspection.runnerFiles,
    };
    final read = admit(inspection.builds.first, guide: inspection);
    final publicKey = '04${'11' * 64}';
    final proof = <String, dynamic>{
      'state': 'ready',
      'busy': false,
      'failed': false,
      'device_id': read.device.id,
      'serial': read.device.serial,
      'article_id': read.article.articleId,
      'article_revision_id': read.article.id,
      'role': read.build.role,
      'build': read.build.source,
      'hardware': read.device.hardwareUid,
      'boot': '22' * 16,
      'public_key': publicKey,
      'challenge': '33' * 32,
      'signature': '44' * 64,
    };
    final valid = <String, dynamic>{
      'v': 1,
      'id': 8,
      'ok': true,
      'type': 'credential_storage',
      'role': read.build.role,
      'build': read.build.source,
      'hardware': read.device.hardwareUid,
      'state': 'blank',
      'busy': false,
      'failed': false,
      'last_request': 7,
      'sha256': '55' * 32,
      'boot': proof['boot'],
      'identity_proof': proof,
    };
    var returned = valid;
    final runner = ProcessProvisioningRunner(
      root.path,
      root,
      fileDigest: (file) async =>
          pins[file.path.substring(root.path.length + 1)]!,
      startProcess: (path, args) {
        expect(args, ['-B', '${root.path}/tools/credential_inspection.py']);
        return Process.start('/usr/bin/python3', [
          '-c',
          'import sys; sys.stdin.read(); print(sys.argv[1])',
          jsonEncode(returned),
        ]);
      },
    );
    final response = await runner.readBenchInspection(
      fixtures.actor,
      read,
      publicKey,
    );
    expect(response, valid);
    expect(read.inspectionParameters(publicKey)['public_key'], publicKey);
    for (final change in [
      {'identity_proof': null},
      {'v': 2},
      {'ok': false},
      {'id': 0},
      {'role': 'Core'},
      {'build': '00' * 32},
      {'hardware': '00' * 8},
      {'state': 'unavailable'},
      {'busy': true},
      {'failed': true},
      {'last_request': 0},
      {'sha256': 'bad'},
      {'boot': '00' * 16},
      {
        'identity_proof': {...proof, 'public_key': '04${'22' * 64}'},
      },
      {
        'identity_proof': {...proof, 'challenge': 'bad'},
      },
      {
        'identity_proof': {...proof, 'signature': 'bad'},
      },
      {
        'identity_proof': {...proof, 'challenge': '0' * 64},
      },
      {
        'boot': '0' * 32,
        'identity_proof': {...proof, 'boot': '0' * 32},
      },
    ]) {
      returned = {...valid, ...change};
      await expectLater(
        runner.readBenchInspection(fixtures.actor, read, publicKey),
        throwsA(isA<ProvisioningFailure>()),
      );
    }
    await expectLater(
      runner.readBenchInspection(fixtures.actor, read, 'a' * 9000),
      throwsFormatException,
    );
    final failure = ProcessProvisioningRunner(
      root.path,
      root,
      fileDigest: (file) async =>
          pins[file.path.substring(root.path.length + 1)]!,
      startProcess: (_, _) => Process.start('/usr/bin/false', []),
    );
    await expectLater(
      failure.readBenchInspection(fixtures.actor, read, publicKey),
      throwsA(isA<ProvisioningFailure>()),
    );
  });

  test('delivery runner retains only bound public proof evidence', () async {
    final guide = BenchDefinition.fromSnapshot(
      await rootBundle.loadString(BenchDefinition.readinessAsset),
    );
    final root = await Directory.systemTemp.createTemp('delivery-contract-');
    addTearDown(() => root.delete(recursive: true));
    for (final lock in [
      'usb-provisioning.lock.json',
      'control-storage.lock.json',
    ]) {
      await File('vendor/$lock').copy('${root.path}/$lock');
    }
    final pins = {
      ...ProcessProvisioningRunner.pins,
      ...ProcessProvisioningRunner.controlPins,
      ...guide.runnerFiles,
    };
    final read = admit(guide.builds.first, guide: guide),
        key = '04${'11' * 64}';
    final credential = PublicFactoryCredential.fromJson(
      {
        'v': 1,
        'device_id': read.device.id,
        'role': read.build.role,
        'credential': '010203',
        'credential_sha256':
            '039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81',
      },
      deviceId: read.device.id,
      role: read.build.role,
      expectedDigest:
          '039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81',
    );
    final identity = <String, dynamic>{
      'v': 1,
      'ok': true,
      'type': 'identity',
      'algorithm': 'P256-SHA256',
      'state': 'ready',
      'busy': false,
      'failed': false,
      'device_id': read.device.id,
      'serial': read.device.serial,
      'article_id': read.article.articleId,
      'article_revision_id': read.article.id,
      'role': read.build.role,
      'build': read.build.source,
      'hardware': read.device.hardwareUid,
      'boot': '22' * 16,
      'public_key': key,
      'challenge': '33' * 32,
      'signature': '44' * 64,
    };
    final proof = <String, dynamic>{
      'v': 1,
      'id': 9,
      'ok': true,
      'type': 'credential_delivery',
      'role': read.build.role,
      'build': read.build.source,
      'boot': identity['boot'],
      'hardware': read.device.hardwareUid,
      'device_id': read.device.id,
      'serial': read.device.serial,
      'article_id': read.article.articleId,
      'article_revision_id': read.article.id,
      'transfer_id': 1,
      'challenge': '55' * 32,
      'credential_revision': 1,
      'content_id': '66' * 32,
      'envelope_sha256': credential.digest,
      'signature': '77' * 64,
    };
    Json returned = {'identity_proof': identity, 'delivery_proof': proof};
    final runner = ProcessProvisioningRunner(
      root.path,
      root,
      fileDigest: (file) async =>
          pins[file.path.substring(root.path.length + 1)]!,
      startProcess: (_, args) {
        expect(args, ['-B', '${root.path}/tools/credential_delivery.py']);
        return Process.start('/usr/bin/python3', [
          '-c',
          'import sys; sys.stdin.read(); print(sys.argv[1])',
          jsonEncode(returned),
        ]);
      },
    );
    expect(
      await runner.readBenchDelivery(fixtures.actor, read, key, credential),
      returned,
    );
    for (final change in <Json>[
      {'boot': 'ff' * 16},
      {'device_id': fixtures.other},
      {'role': 'Core'},
      {'envelope_sha256': 'ff' * 32},
      {'challenge': identity['challenge']},
      {'content_id': '0' * 64},
      {'signature': '0' * 128},
      {'extra': 'private'},
    ]) {
      returned = {
        'identity_proof': identity,
        'delivery_proof': {...proof, ...change},
      };
      await expectLater(
        runner.readBenchDelivery(fixtures.actor, read, key, credential),
        throwsA(isA<ProvisioningFailure>()),
      );
    }
  });

  test('readiness runner verifies inspection, proof, boot and state', () async {
    final guide = BenchDefinition.fromSnapshot(
      await rootBundle.loadString(BenchDefinition.readinessAsset),
    );
    final root = await Directory.systemTemp.createTemp('readiness-contract-');
    addTearDown(() => root.delete(recursive: true));
    for (final lock in [
      'usb-provisioning.lock.json',
      'control-storage.lock.json',
    ]) {
      await File('vendor/$lock').copy('${root.path}/$lock');
    }
    final pins = {
      ...ProcessProvisioningRunner.pins,
      ...ProcessProvisioningRunner.controlPins,
      ...guide.runnerFiles,
    };
    final read = admit(guide.builds.first, guide: guide);
    final key = '04${'11' * 64}';
    final proof = <String, dynamic>{
      'state': 'ready',
      'busy': false,
      'failed': false,
      'device_id': read.device.id,
      'serial': read.device.serial,
      'article_id': read.article.articleId,
      'article_revision_id': read.article.id,
      'role': read.build.role,
      'build': read.build.source,
      'hardware': read.device.hardwareUid,
      'boot': '22' * 16,
      'public_key': key,
      'challenge': '33' * 32,
      'signature': '44' * 64,
    };
    final inspection = <String, dynamic>{
      'v': 1,
      'id': 8,
      'ok': true,
      'type': 'credential_storage',
      'role': read.build.role,
      'build': read.build.source,
      'hardware': read.device.hardwareUid,
      'state': 'blank',
      'busy': false,
      'failed': false,
      'last_request': 7,
      'sha256': '55' * 32,
      'boot': proof['boot'],
      'identity_proof': proof,
    };
    final valid = <String, dynamic>{
      'v': 1,
      'id': 9,
      'ok': true,
      'type': 'credential_readiness',
      'role': read.build.role,
      'build': read.build.source,
      'hardware': read.device.hardwareUid,
      'boot': proof['boot'],
      'state': 'empty',
      'revision': 0,
      'content_id': '',
      'inspection': inspection,
      'identity_proof': proof,
    };
    var returned = valid;
    final runner = ProcessProvisioningRunner(
      root.path,
      root,
      fileDigest: (file) async =>
          pins[file.path.substring(root.path.length + 1)]!,
      startProcess: (path, args) {
        expect(args, ['-B', '${root.path}/tools/credential_readiness.py']);
        return Process.start('/usr/bin/python3', [
          '-c',
          'import sys; sys.stdin.read(); print(sys.argv[1])',
          jsonEncode(returned),
        ]);
      },
    );
    expect(await runner.readBenchReadiness(fixtures.actor, read, key), valid);
    for (final change in [
      {
        'state': 'ready',
        'revision': 1,
        'content_id': 'aa' * 32,
        'inspection': {...inspection, 'state': 'recognizable'},
      },
      {
        'state': 'pending',
        'inspection': {...inspection, 'state': 'interrupted'},
      },
    ]) {
      returned = {...valid, ...change};
      expect(
        await runner.readBenchReadiness(fixtures.actor, read, key),
        returned,
      );
    }
    for (final change in [
      {'inspection': null},
      {'identity_proof': null},
      {'boot': 'ff' * 16},
      {'state': 'unavailable'},
      {'state': 'ready', 'revision': 1, 'content_id': 'aa' * 32},
      {'revision': 1},
      {'content_id': 'aa' * 32},
      {'hardware': 'ff' * 8},
      {'build': 'ff' * 32},
      {'id': 0},
      {
        'inspection': {
          ...inspection,
          'identity_proof': {...proof, 'public_key': '04${'22' * 64}'},
        },
      },
      {
        'inspection': {...inspection, 'sha256': 'bad'},
      },
    ]) {
      returned = {...valid, ...change};
      await expectLater(
        runner.readBenchReadiness(fixtures.actor, read, key),
        throwsA(isA<ProvisioningFailure>()),
      );
    }
  });

  test(
    'only the reviewed guide binds the read, even after a caller edits a view',
    () {
      expect(definition.guide['key'], 'provisioned-identity');
      expect(definition.guide['revision'], 2);
      expect(definition.guide['steps'], hasLength(7));
      definition.guide['runner']['id'] = 'install';
      expect(definition.guide['runner']['id'], 'p1.identity');
      for (final changed in [
        snapshot.replaceFirst('"revision": 2', '"revision": 3'),
        snapshot.replaceFirst('p1.identity', 'install'),
        snapshot.replaceFirst('"number": 2', '"number": 8'),
        snapshot.replaceFirst('Read the serial', 'Guess the serial'),
        '{}',
      ]) {
        expect(
          () => BenchDefinition.fromSnapshot(changed),
          throwsFormatException,
        );
      }
    },
  );

  test(
    'retains the exact legacy definition and its original runner pins',
    () async {
      final legacy = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(BenchDefinition.legacyAsset),
      );
      expect(legacy.snapshotDigest, BenchDefinition.legacyDigest);
      expect(legacy.guide['revision'], 1);
      expect(legacy.runnerFiles, hasLength(5));
      expect(definition.runnerFiles.length, greaterThan(5));
    },
  );

  test('requires the registered revision, application target and exact role image tuple', () {
    final link = definition.builds.first;
    final core = definition.builds.last;
    final blocked = throwsA(isA<ProvisioningFailure>());
    expect(
      () => admit(link, device: {'provisioning_state': 'reserved'}),
      blocked,
    );
    expect(
      () => admit(link, device: {'article_revision_id': fixtures.other}),
      blocked,
    );
    expect(() => admit(link, device: {'hardware_uid': null}), blocked);
    expect(() => admit(link, target: {'hardware': '1' * 16}), blocked);
    expect(() => admit(link, target: usb.targetJson('bootloader')), blocked);
    expect(() => admit(link, article: {'role': 'Core'}), blocked);
    for (final bad in [
      (
        role: 'Phone',
        version: link.version,
        source: link.source,
        artifact: link.artifact,
      ),
      (
        role: link.role,
        version: '0.4.1',
        source: link.source,
        artifact: link.artifact,
      ),
      (
        role: link.role,
        version: link.version,
        source: link.source.substring(0, 8),
        artifact: link.artifact,
      ),
      (
        role: link.role,
        version: link.version,
        source: link.source,
        artifact: core.artifact,
      ),
    ]) {
      expect(() => admit(bad), blocked);
    }
  });

  test('shared process action with explicit role for claimed CORE and unclaimed LINK', () async {
    final root = await Directory.systemTemp.createTemp('identity-contract-');
    addTearDown(() => root.delete(recursive: true));
    for (final lock in [
      'usb-provisioning.lock.json',
      'control-storage.lock.json',
    ]) {
      await File('vendor/$lock').copy('${root.path}/$lock');
    }
    final pins = {
      ...ProcessProvisioningRunner.pins,
      ...ProcessProvisioningRunner.controlPins,
      ...definition.runnerFiles,
    };
    final checked = <String>{};
    var launches = 0;
    for (final build in definition.builds) {
      final read = admit(build);
      final frame = {
        'state': 'ready',
        'busy': false,
        'failed': false,
        'device_id': fixtures.device,
        'serial': read.device.serial,
        'article_id': fixtures.other,
        'article_revision_id': fixtures.revision,
      };
      final runner = ProcessProvisioningRunner(
        root.path,
        root,
        fileDigest: (file) async {
          final name = file.path.substring(root.path.length + 1);
          checked.add(name);
          return pins[name]!;
        },
        startProcess: (path, args) {
          launches++;
          expect(args, [
            '-B',
            '${root.path}/tools/provision.py',
            'identity',
            '--hardware',
            usb.hardware,
            '--source',
            build.source,
            '--role',
            build.role,
          ]);
          return Process.start('/bin/echo', [jsonEncode(frame)]);
        },
      );
      expect(await runner.readBenchIdentity(fixtures.actor, read), frame);
      expect(checked, pins.keys.toSet());
      for (final change in [
        {'state': 'empty'},
        {'state': 'pending'},
        {'state': 'fault'},
        {'busy': true},
        {'failed': true},
        {'device_id': fixtures.other},
        {'serial': 'D000000000124'},
        {'article_id': fixtures.device},
        {'article_revision_id': fixtures.device},
      ]) {
        expect(
          () => read.checkRegistryIdentity({...frame, ...change}),
          throwsA(isA<ProvisioningFailure>()),
        );
      }
    }
    for (final name in definition.runnerFiles.keys) {
      final original = pins[name]!;
      pins[name] = '0' * 64;
      final runner = ProcessProvisioningRunner(
        root.path,
        root,
        fileDigest: (file) async =>
            pins[file.path.substring(root.path.length + 1)]!,
        startProcess: (_, _) =>
            throw StateError('Must stop before process start'),
      );
      await expectLater(
        runner.readBenchIdentity(
          fixtures.actor,
          admit(definition.builds.first),
        ),
        throwsFormatException,
      );
      pins[name] = original;
    }
    final unavailable = ProcessProvisioningRunner(
      root.path,
      root,
      fileDigest: (file) async =>
          pins[file.path.substring(root.path.length + 1)]!,
      startProcess: (_, _) => Process.start('/usr/bin/false', []),
    );
    await expectLater(
      unavailable.readBenchIdentity(
        fixtures.actor,
        admit(definition.builds.first),
      ),
      throwsA(
        isA<ProvisioningFailure>().having(
          (e) => e.message,
          'diagnostic',
          contains('identity read failed'),
        ),
      ),
    );
    final commands = <String>[];
    final wrongTarget = ProcessProvisioningRunner(
      root.path,
      root,
      fileDigest: (file) async =>
          pins[file.path.substring(root.path.length + 1)]!,
      startProcess: (path, args) {
        commands.add(args[2]);
        if (args[2] == 'inventory') {
          return Process.start('/bin/echo', ['{"targets":[],"builds":[]}']);
        }
        return Process.start('/usr/bin/python3', [
          '-c',
          'import sys; print("Connected device or firmware does not match selection", file=sys.stderr); sys.exit(1)',
        ]);
      },
    );
    expect(await wrongTarget.discoverBench(fixtures.actor, definition), {
      'targets': [],
      'builds': [],
    });
    Json? diagnostic;
    await expectLater(
      wrongTarget.readBenchIdentity(
        fixtures.actor,
        admit(definition.builds.first),
        onDiagnostic: (d) => diagnostic = d,
      ),
      throwsA(isA<BenchBlocked>()),
    );
    expect(diagnostic!['exit_code'], 1);
    expect(commands, ['inventory', 'identity']);
    expect(launches, definition.builds.length);
  });
  test(
    'crypto probe runner binds identity, boot, build and successful checks',
    () async {
      final guide = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(BenchDefinition.cryptoProbeAsset),
      );
      final root = await Directory.systemTemp.createTemp('crypto-contract-');
      addTearDown(() => root.delete(recursive: true));
      for (final lock in [
        'usb-provisioning.lock.json',
        'control-storage.lock.json',
      ]) {
        await File('vendor/$lock').copy('${root.path}/$lock');
      }
      final pins = {
        ...ProcessProvisioningRunner.pins,
        ...ProcessProvisioningRunner.controlPins,
        ...guide.runnerFiles,
      };
      final read = admit(guide.builds.first, guide: guide);
      final key = '04${'11' * 64}';
      final proof = <String, dynamic>{
        'state': 'ready',
        'busy': false,
        'failed': false,
        'device_id': read.device.id,
        'serial': read.device.serial,
        'article_id': read.article.articleId,
        'article_revision_id': read.article.id,
        'role': read.build.role,
        'build': read.build.source,
        'hardware': read.device.hardwareUid,
        'boot': '22' * 16,
        'public_key': key,
        'challenge': '33' * 32,
        'signature': '44' * 64,
      };
      final after = {...proof, 'challenge': '55' * 32};
      final frame = <String, dynamic>{
        'v': 1,
        'id': 8,
        'ok': true,
        'type': 'crypto_probe',
        'role': read.build.role,
        'build': read.build.source,
        'hardware': read.device.hardwareUid,
        'boot': proof['boot'],
        'run_id': 1,
        'state': 'passed',
        'cancel_requested': false,
        'hash': true,
        'signature': true,
        'agreement': true,
        'random': true,
        'stack_free_words': 777,
        'elapsed_ms': null,
      };
      final valid = <String, dynamic>{
        'outcome': 'passed',
        'before_proof': proof,
        'after_proof': after,
        'frame': frame,
        'host_elapsed_ms': 42,
      };
      var returned = valid;
      final runner = ProcessProvisioningRunner(
        root.path,
        root,
        fileDigest: (file) async =>
            pins[file.path.substring(root.path.length + 1)]!,
        startProcess: (path, args) {
          expect(args, ['-B', '${root.path}/tools/crypto_probe.py']);
          return Process.start('/usr/bin/python3', [
            '-c',
            'import sys; sys.stdin.read(); print(sys.argv[1])',
            jsonEncode(returned),
          ]);
        },
      );
      expect(await runner.readCryptoProbe(fixtures.actor, read, key), valid);
      returned = {
        ...valid,
        'frame': {...frame, 'elapsed_ms': 5},
      };
      expect(
        (await runner.readCryptoProbe(fixtures.actor, read, key))['outcome'],
        'passed',
      );
      for (final change in [
        {'before_proof': null},
        {
          'after_proof': {...after, 'boot': '66' * 16},
        },
        {
          'after_proof': {...after, 'challenge': proof['challenge']},
        },
        {
          'frame': {...frame, 'run_id': 0},
        },
        {
          'frame': {...frame, 'boot': '66' * 16},
        },
        {
          'frame': {...frame, 'hash': false},
        },
        {
          'frame': {...frame, 'stack_free_words': null},
        },
        {
          'frame': {...frame, 'cancel_requested': true},
        },
        {
          'frame': {...frame, 'elapsed_ms': -1},
        },
        {
          'frame': {...frame, 'elapsed_ms': 0x100000000},
        },
        {'host_elapsed_ms': null},
      ]) {
        returned = {...valid, ...change};
        await expectLater(
          runner.readCryptoProbe(fixtures.actor, read, key),
          throwsA(isA<ProvisioningFailure>()),
        );
      }
      returned = {
        'outcome': 'interrupted',
        'frame': frame,
        'error': 'lost response',
      };
      expect(
        (await runner.readCryptoProbe(fixtures.actor, read, key))['outcome'],
        'interrupted',
      );
    },
  );
  test('reentry runner requires every independent safety result', () async {
    final guide = BenchDefinition.fromSnapshot(
      await rootBundle.loadString(BenchDefinition.cryptoReentryAsset),
    );
    final root = await Directory.systemTemp.createTemp('reentry-contract-');
    addTearDown(() => root.delete(recursive: true));
    for (final lock in [
      'usb-provisioning.lock.json',
      'control-storage.lock.json',
    ]) {
      await File('vendor/$lock').copy('${root.path}/$lock');
    }
    final pins = {
      ...ProcessProvisioningRunner.pins,
      ...ProcessProvisioningRunner.controlPins,
      ...guide.runnerFiles,
    };
    final read = admit(guide.builds.first, guide: guide);
    final key = '04${'11' * 64}';
    final proof = <String, dynamic>{
      'state': 'ready',
      'busy': false,
      'failed': false,
      'device_id': read.device.id,
      'serial': read.device.serial,
      'article_id': read.article.articleId,
      'article_revision_id': read.article.id,
      'role': read.build.role,
      'build': read.build.source,
      'hardware': read.device.hardwareUid,
      'boot': '22' * 16,
      'public_key': key,
      'challenge': '33' * 32,
      'signature': '44' * 64,
    };
    final frame = <String, dynamic>{
      'v': 1,
      'id': 8,
      'ok': true,
      'type': 'crypto_reentry',
      'role': read.build.role,
      'build': read.build.source,
      'hardware': read.device.hardwareUid,
      'boot': proof['boot'],
      'run_id': 1,
      'state': 'passed',
      'cancel_requested': false,
      'nested_refused': true,
      'outer_failed': true,
      'output_cleared': true,
      'input_intact': true,
      'later_hash': true,
      'stack_free_words': 777,
    };
    final valid = <String, dynamic>{
      'outcome': 'passed',
      'before_proof': proof,
      'after_proof': {...proof, 'challenge': '55' * 32},
      'frame': frame,
      'host_elapsed_ms': 42,
    };
    var returned = valid;
    final runner = ProcessProvisioningRunner(
      root.path,
      root,
      fileDigest: (file) async =>
          pins[file.path.substring(root.path.length + 1)]!,
      startProcess: (path, args) {
        expect(args, ['-B', '${root.path}/tools/crypto_probe.py', '--reentry']);
        return Process.start('/usr/bin/python3', [
          '-c',
          'import sys; sys.stdin.read(); print(sys.argv[1])',
          jsonEncode(returned),
        ]);
      },
    );
    expect(await runner.readCryptoProbe(fixtures.actor, read, key), valid);
    for (final name in [
      'nested_refused',
      'outer_failed',
      'output_cleared',
      'input_intact',
      'later_hash',
    ]) {
      returned = {
        ...valid,
        'frame': {...frame, name: false},
      };
      await expectLater(
        runner.readCryptoProbe(fixtures.actor, read, key),
        throwsA(isA<ProvisioningFailure>()),
      );
    }
    returned = {
      ...valid,
      'frame': {...frame, 'type': 'crypto_probe'},
    };
    await expectLater(
      runner.readCryptoProbe(fixtures.actor, read, key),
      throwsA(isA<ProvisioningFailure>()),
    );
  });
  test('authority maintenance binds one confirmation and records verified blank or preserved bytes', () async {
    final guide = BenchDefinition.fromSnapshot(
      await rootBundle.loadString(BenchDefinition.authorityPreparationAsset),
    );
    final root = await Directory.systemTemp.createTemp(
      'authority-maintenance-',
    );
    addTearDown(() => root.delete(recursive: true));
    for (final name in [
      'usb-provisioning.lock.json',
      'control-storage.lock.json',
    ]) {
      await File('vendor/$name').copy('${root.path}/$name');
    }
    final pins = {
      ...ProcessProvisioningRunner.pins,
      ...ProcessProvisioningRunner.controlPins,
      ...guide.runnerFiles,
    };
    final read = admit(guide.builds.first, guide: guide);
    final publicKey = '04${'11' * 64}';
    final selection = read.inspectionParameters(publicKey);
    final image = guide.guide['disposable_images'][read.build.role];
    final blank = {
      'definition': 'c852-authority-inspection.v1',
      'revision': 1,
      'outcome': 'passed',
      'boot': 'ab' * 16,
      'role': read.build.role,
      'serial': read.device.serial,
      'build': read.build.source,
      'artifact': read.build.artifact,
      'hardware': read.device.hardwareUid,
      'classification': 'blank',
      'banks': ['blank', 'blank', 'blank'],
      'sha256':
          '1df8949b2e345ab8c00cb81fb6b83686e20a4080f969e5cd8b8d520a07cdaba2',
    };
    final seen = {
      ...blank,
      'classification': 'unknown',
      'sha256': image['sha256'],
      'banks': ['unknown', 'unknown', 'unknown'],
    };
    final reviewed = {
      'selection': selection,
      'image': image['name'],
      'range': guide.guide['range'],
      'ticket': 13,
      'attempt_id': fixtures.device,
      'inspection': seen,
    };
    final envelope = {
      ...reviewed,
      'expires_ms': 25000,
      'review_token': 'bc' * 32,
    };
    final blankReview = {...reviewed, 'inspection': blank};
    for (final mode in [
      'blank',
      'prepared',
      'preserved',
      'cancelled',
      'wrong_review',
      'wrong_result',
      'bad_readback',
      'approval_lost',
      'zero_reviews',
      'abandoned',
    ]) {
      final writes = !{'blank', 'preserved', 'zero_reviews'}.contains(mode);
      final review = {
        ...envelope,
        if (mode == 'wrong_review')
          'selection': {...selection, 'hardware': '0' * 16},
      };
      final result = <String, dynamic>{
        'passed': !{'cancelled', 'preserved'}.contains(mode),
        'outcome': mode == 'blank'
            ? 'already_blank'
            : {'preserved', 'cancelled'}.contains(mode)
            ? mode
            : 'prepared',
        'review': mode == 'blank'
            ? blankReview
            : {
                ...reviewed,
                if (mode == 'wrong_result') 'attempt_id': fixtures.other,
                if (!{'cancelled', 'preserved'}.contains(mode))
                  'after': {
                    ...blank,
                    if (mode == 'bad_readback') 'boot': 'fe' * 16,
                  },
              },
      };
      final runner = ProcessProvisioningRunner(
        root.path,
        root,
        fileDigest: (file) async =>
            pins[file.path.substring(root.path.length + 1)]!,
        startProcess: (program, args) {
          expect(args, contains('${root.path}/tools/authority_preparation.py'));
          return Process.start('/usr/bin/python3', [
            '-c',
            'import sys,json\njson.loads(sys.stdin.readline())\n'
                'if sys.argv[1]=="yes":\n print(sys.argv[2],flush=True)\n sys.stdin.readline()\n'
                'if sys.argv[4]!="abandoned": print(sys.argv[3],flush=True)\n',
            writes ? 'yes' : 'no',
            jsonEncode({'event': 'review', 'data': review}),
            jsonEncode({'event': 'result', 'data': result}),
            mode,
          ]);
        },
      );
      int confirmations = 0;
      final resultFuture = runner.readBenchPreparation(
        fixtures.actor,
        read,
        publicKey,
        fixtures.device,
        (r) async {
          confirmations++;
          return {
            'confirm': !{'cancelled', 'approval_lost'}.contains(mode),
            'review_token': r['review_token'],
          };
        },
      );
      if (mode == 'blank' || mode == 'prepared') {
        final value = await resultFuture;
        expect(
          value['state'],
          contains(mode == 'blank' ? 'zero erases' : 'six pages verified'),
        );
        expect(confirmations, mode == 'blank' ? 0 : 1);
      } else if (mode == 'cancelled') {
        await expectLater(resultFuture, throwsA(isA<BenchCancelled>()));
      } else if (mode == 'preserved') {
        await expectLater(resultFuture, throwsA(isA<BenchBlocked>()));
      } else {
        await expectLater(
          resultFuture,
          throwsA(anyOf(isA<FormatException>(), isA<ProvisioningFailure>())),
        );
      }
    }
  });

  test('authority inspection checks both qualified images before USB and validates two fresh reads', () async {
    final guide = BenchDefinition.fromSnapshot(
      await rootBundle.loadString(BenchDefinition.authorityAsset),
    );
    final root = await Directory.systemTemp.createTemp('authority-usb-');
    addTearDown(() => root.delete(recursive: true));
    for (final name in [
      'usb-provisioning.lock.json',
      'control-storage.lock.json',
    ]) {
      await File('vendor/$name').copy('${root.path}/$name');
    }
    final pins = {
      ...ProcessProvisioningRunner.pins,
      ...ProcessProvisioningRunner.controlPins,
      ...guide.runnerFiles,
    };
    final key = '04${'11' * 64}';
    final read = admit(guide.builds.first, guide: guide);
    final digest = 'a5' * 32;
    final proof = <String, dynamic>{
      'state': 'ready',
      'busy': false,
      'failed': false,
      'boot': '12' * 16,
      'challenge': '01' * 32,
      'signature': 'ac' * 64,
      'device_id': read.device.id,
      'serial': read.device.serial,
      'article_id': read.article.articleId,
      'article_revision_id': read.article.id,
      'public_key': key,
      'role': read.build.role,
      'build': read.build.source,
      'hardware': read.device.hardwareUid,
    };
    final scan = <String, dynamic>{
      'type': 'authority_storage',
      'inspection_version': 1,
      'busy': false,
      'request': 21,
      'boot': proof['boot'],
      'role': read.build.role,
      'build': read.build.source,
      'hardware': read.device.hardwareUid,
      'state': 6,
      'banks': [2, 5, 2],
      'sha256': digest,
    };
    final summary = <String, dynamic>{
      'definition': 'c852-authority-inspection.v1',
      'revision': 1,
      'outcome': 'passed',
      'role': read.build.role,
      'hardware': read.device.hardwareUid,
      'serial': read.device.serial,
      'boot': proof['boot'],
      'build': read.build.source,
      'artifact': read.build.artifact,
      'classification': 'review',
      'banks': ['blank', 'unknown', 'blank'],
      'sha256': digest,
    };
    final valid = <Json>[
      {'before_proof': proof},
      {'scan': 1, 'frame': scan},
      {
        'scan': 2,
        'frame': {...scan, 'request': 29},
      },
      {
        'after_proof': {...proof, 'challenge': '02' * 32},
      },
      {'result': summary},
    ];
    var rows = valid;
    var checks = 0;
    var compatible = true;
    var corruptPin = false;
    var runExit = 0;
    final reconciliationProgram = await rootBundle.loadString(
      'assets/bench/factory_authority_reconciliation.py',
    );
    ProcessProvisioningRunner runnerFor({
      Duration timeout = const Duration(seconds: 10),
      bool hang = false,
      BenchDefinition? factoryGuide,
      String? reconciliation,
    }) => ProcessProvisioningRunner(
      root.path,
      root,
      factoryInspectionGuide: factoryGuide,
      factoryReconciliationProgram: reconciliation,
      timeout: timeout,
      fileDigest: (f) async {
        final name = f.path.substring(root.path.length + 1);
        return corruptPin ? '' : factoryGuide?.runnerFiles[name] ?? pins[name]!;
      },
      startProcess: (python, args) {
        if (args.contains('--check-image')) {
          checks++;
          return Process.start('/usr/bin/python3', [
            '-c',
            hang ? 'import time; time.sleep(10)' : 'import sys,json; r=json.load(sys.stdin); assert r["role"] in ["Link","Core"]; print(sys.argv[1])',
            jsonEncode({'compatible': compatible}),
          ]);
        }
        expect(
          args,
          reconciliation == null
              ? ['-B', '${root.path}/tools/authority_inspection.py']
              : ['-B', '-c', reconciliation, root.path],
        );
        return Process.start('/usr/bin/python3', [
          '-c',
          'import sys;sys.stdin.read();print(sys.argv[1]);sys.exit(int(sys.argv[2]))',
          rows.map(jsonEncode).join('\n'),
          runExit.toString(),
        ]);
      },
    );
    final runner = runnerFor();
    expect(await runner.supportsAuthorityInspection(definition), isFalse);
    expect(await runner.supportsAuthorityInspection(guide), isTrue);
    expect(checks, 2);
    compatible = false;
    expect(await runner.supportsAuthorityInspection(guide), isFalse);
    corruptPin = true;
    expect(await runner.supportsAuthorityInspection(guide), isFalse);
    corruptPin = false;
    expect(
      await runnerFor(
        timeout: const Duration(milliseconds: 150),
        hang: true,
      ).supportsAuthorityInspection(guide),
      isFalse,
    );
    final good = await runner.readAuthority(fixtures.actor, read, key);
    expect(good['classification'], 'review');
    expect(good['sha256'], digest);
    expect(good['observations'], valid);
    List<Json> blankReport(String hash, List<int> bankStates) {
      final blank = {...scan, 'state': 2, 'banks': bankStates, 'sha256': hash};
      return [
        valid.first,
        {'scan': 1, 'frame': blank},
        {
          'scan': 2,
          'frame': {...blank, 'request': 29},
        },
        valid[3],
        {
          'result': {
            ...summary,
            'classification': 'blank',
            'banks': [
              for (final bank in bankStates) bank == 2 ? 'blank' : 'unknown',
            ],
            'sha256': hash,
          },
        },
      ];
    }

    const erasedDigest =
        '1df8949b2e345ab8c00cb81fb6b83686e20a4080f969e5cd8b8d520a07cdaba2';
    rows = blankReport(erasedDigest, [2, 2, 2]);
    expect(
      (await runner.readAuthority(fixtures.actor, read, key))['classification'],
      'blank',
    );
    Future<Json> factoryRead(BenchDefinition? guide) =>
        runnerFor(factoryGuide: guide).execute(
          account: fixtures.actor,
          command: 'factory-authority-inspection',
          parameters: read.inspectionParameters(key),
        );
    expect((await factoryRead(guide))['classification'], 'blank');
    final c883FactoryGuide = BenchDefinition.fromSnapshot(
      await File(BenchDefinition.factoryAuthorityAsset).readAsString(),
    );
    expect((await factoryRead(c883FactoryGuide))['classification'], 'blank');
    Future<Json> reconcile(String? program) =>
        runnerFor(
          factoryGuide: c883FactoryGuide,
          reconciliation: program,
        ).execute(
          account: fixtures.actor,
          command: 'factory-authority-inspection',
          parameters: {
            ...read.inspectionParameters(key),
            'allow_initialized_core': true,
          },
        );
    await expectLater(reconcile(null), throwsFormatException);
    await expectLater(reconcile('changed adapter'), throwsFormatException);
    expect((await reconcile(reconciliationProgram))['classification'], 'blank');
    corruptPin = true;
    await expectLater(
      factoryRead(c883FactoryGuide),
      throwsA(isA<BenchBlocked>()),
    );
    corruptPin = false;
    await expectLater(factoryRead(null), throwsA(isA<ProvisioningFailure>()));
    await expectLater(
      factoryRead(definition),
      throwsA(isA<ProvisioningFailure>()),
    );
    for (final bad in <List<Json>>[
      blankReport(digest, [2, 2, 2]),
      blankReport(erasedDigest, [2, 5, 2]),
      valid.sublist(1),
      [
        valid[0],
        valid[1],
        {'scan': 2, 'frame': scan},
        ...valid.skip(3),
      ],
      [
        valid[0],
        valid[1],
        {
          'scan': 2,
          'frame': {...scan, 'request': 23, 'sha256': '99' * 32},
        },
        ...valid.skip(3),
      ],
      [
        ...valid.take(4),
        {
          'result': {...summary, 'classification': 'blank'},
        },
      ],
      [
        ...valid.take(3),
        {
          'after_proof': {...proof, 'boot': 'aa' * 16},
        },
        valid.last,
      ],
    ]) {
      rows = bad;
      await expectLater(
        runner.readAuthority(fixtures.actor, read, key),
        throwsA(isA<ProvisioningFailure>()),
      );
    }
    await expectLater(
      runner.readAuthority(fixtures.actor, admit(definition.builds.first), key),
      throwsA(isA<BenchBlocked>()),
    );
    runExit = 1;
    Json? diagnostic;
    await expectLater(
      runner.readAuthority(
        fixtures.actor,
        read,
        key,
        onDiagnostic: (d) => diagnostic = d,
      ),
      throwsA(isA<ProvisioningFailure>()),
    );
    expect(diagnostic?['exit_code'], 1);
  });

  test(
    'CORE setup inspection checks the exact build and retains two bound reads',
    () async {
      final guide = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(BenchDefinition.coreSetupReadbackAsset),
      );
      expect(guide.observesCoreSetup, isTrue);
      expect(guide.isFactoryAuthorityInspection, isFalse);
      final root = await Directory.systemTemp.createTemp('core-setup-usb-');
      addTearDown(() => root.delete(recursive: true));
      for (final name in [
        'usb-provisioning.lock.json',
        'control-storage.lock.json',
      ]) {
        await File('vendor/$name').copy('${root.path}/$name');
      }
      final read = admit(guide.builds.single, guide: guide);
      final key = '04${'11' * 64}';
      final binding = {
        'boot': '12' * 16,
        'role': read.build.role,
        'build': read.build.source,
        'hardware': read.device.hardwareUid,
      };
      final proof = <String, dynamic>{
        ...binding,
        'state': 'ready',
        'busy': false,
        'failed': false,
        'challenge': '01' * 32,
        'signature': 'ac' * 64,
        'device_id': read.device.id,
        'serial': read.device.serial,
        'article_id': read.article.articleId,
        'article_revision_id': read.article.id,
        'public_key': key,
      };
      final setup = <String, dynamic>{
        'state': 'ready',
        'core': read.device.id.replaceAll('-', ''),
        'link': 'ca' * 16,
        'journal_generation': 4,
        'grant_revision': 1,
        'core_ownership_sha256': 'ab' * 32,
        'link_ownership_sha256': 'bc' * 32,
        'grant_sha256': 'cd' * 32,
      };
      final scan = <String, dynamic>{
        ...binding,
        'type': 'authority_storage',
        'inspection_version': 1,
        'busy': false,
        'state': 3,
        'banks': [3, 2, 2],
        'sha256': 'de' * 32,
      };
      final summary = <String, dynamic>{
        ...binding,
        'definition': 'c8851-core-setup-readback.v1',
        'revision': 1,
        'outcome': 'passed',
        'serial': read.device.serial,
        'artifact': read.build.artifact,
        'classification': 'existing',
        'banks': ['existing', 'blank', 'blank'],
        'sha256': scan['sha256'],
        'setup': setup,
      };
      Json observe(int index, int ticket, [Json overrides = const {}]) => {
        'scan': index,
        'frame': {...scan, 'request': ticket},
        'setup': {
          ...binding,
          ...setup,
          'type': 'core_setup_readback',
          'readback_version': 1,
          'inspection': ticket,
          ...overrides,
        },
      };
      final valid = <Json>[
        {'before_proof': proof},
        observe(1, 21),
        observe(2, 29),
        {
          'after_proof': {...proof, 'challenge': '02' * 32},
        },
        {'result': summary},
      ];
      var rows = valid;
      var preflights = 0;
      final pins = {
        ...ProcessProvisioningRunner.pins,
        ...ProcessProvisioningRunner.controlPins,
        ...guide.runnerFiles,
      };
      final runner = ProcessProvisioningRunner(
        root.path,
        root,
        fileDigest: (file) async =>
            pins[file.path.substring(root.path.length + 1)]!,
        startProcess: (_, args) {
          final preflight = args.contains('--check-image');
          if (preflight) preflights++;
          expect(args, [
            '-B',
            '${root.path}/tools/core_setup_readback.py',
            if (preflight) '--check-image',
          ]);
          return Process.start('/usr/bin/python3', [
            '-c',
            'import sys,json; assert json.load(sys.stdin)["role"] == "Core"; print(sys.argv[1])',
            preflight ? '{"compatible":true}' : rows.map(jsonEncode).join('\n'),
          ]);
        },
      );
      expect(await runner.supportsAuthorityInspection(guide), isTrue);
      expect(preflights, 1);
      final ready = await runner.readAuthority(fixtures.actor, read, key);
      expect(ready['setup'], setup);
      expect(ready['observations'], valid);
      for (final change in <Json>[
        {'type': 'authority_storage'},
        {'readback_version': 2},
        {'inspection': 21},
        {'role': 'Link'},
        {'hardware': '55' * 8},
        {'build': '55' * 32},
        {'boot': '55' * 16},
        {'link': '55' * 16},
        {'grant_revision': 2},
        {'link_ownership_sha256': '55' * 32},
      ]) {
        rows = [valid[0], valid[1], observe(2, 29, change), ...valid.skip(3)];
        await expectLater(
          runner.readAuthority(fixtures.actor, read, key),
          throwsA(isA<ProvisioningFailure>()),
        );
      }
      for (final change in <Json>[
        {'setup': null},
        {
          'setup': {...setup, 'core': '55' * 16},
        },
        {
          'setup': {...setup, 'state': 'pending'},
        },
        {
          'setup': {...setup, 'grant_sha256': null},
        },
      ]) {
        rows = [
          ...valid.take(4),
          {
            'result': {...summary, ...change},
          },
        ];
        await expectLater(
          runner.readAuthority(fixtures.actor, read, key),
          throwsA(isA<ProvisioningFailure>()),
        );
      }
    },
  );

  for (final (peer, startup) in [(false, false), (true, false), (true, true)]) {
    test(
      '${startup
          ? 'authority startup'
          : peer
          ? 'peer'
          : 'report'} inspection checks builds and two bound reads',
      () async {
        final guide = BenchDefinition.fromSnapshot(
          await rootBundle.loadString(
            startup
                ? BenchDefinition.peerStartupAsset
                : peer
                ? BenchDefinition.peerInspectionAsset
                : BenchDefinition.reportAsset,
          ),
        );
        final root = await Directory.systemTemp.createTemp(
          'report-inspection-',
        );
        addTearDown(() => root.delete(recursive: true));
        for (final name in [
          'usb-provisioning.lock.json',
          'control-storage.lock.json',
        ]) {
          await File('vendor/$name').copy('${root.path}/$name');
        }
        final pins = {
          ...ProcessProvisioningRunner.pins,
          ...ProcessProvisioningRunner.controlPins,
          ...guide.runnerFiles,
        };
        final key = '04${'11' * 64}';
        final read = admit(guide.builds.first, guide: guide);
        final proof = <String, dynamic>{
          'state': 'ready',
          'busy': false,
          'failed': false,
          'boot': '12' * 16,
          'challenge': '01' * 32,
          'signature': 'ac' * 64,
          'device_id': read.device.id,
          'serial': read.device.serial,
          'article_id': read.article.articleId,
          'article_revision_id': read.article.id,
          'public_key': key,
          'role': read.build.role,
          'build': read.build.source,
          'hardware': read.device.hardwareUid,
        };
        final digest = 'a5' * 32;
        final scan = <String, dynamic>{
          'type': peer ? 'peer_storage' : 'report_storage',
          'inspection_version': 1,
          'busy': false,
          'request': 21,
          'boot': proof['boot'],
          'role': read.build.role,
          'build': read.build.source,
          'hardware': read.device.hardwareUid,
          'state': 'unknown',
          'sha256': digest,
        };
        final summary = <String, dynamic>{
          'definition': startup
              ? 'c865-peer-inspection.v2'
              : peer
              ? 'c865-peer-inspection.v1'
              : 'c862-report-inspection.v1',
          'revision': startup ? 2 : 1,
          'outcome': 'passed',
          'role': read.build.role,
          'hardware': read.device.hardwareUid,
          'serial': read.device.serial,
          'boot': proof['boot'],
          'build': read.build.source,
          'artifact': read.build.artifact,
          'classification': 'unknown',
          'sha256': digest,
        };
        final startupFrame = {
          'peer': 2,
          'journal': 0,
          'worker_stack_free_bytes': 3000,
        };
        if (startup) summary['startup'] = startupFrame;
        final valid = <Json>[
          {'before_proof': proof},
          {'scan': 1, 'frame': scan},
          {
            'scan': 2,
            'frame': {...scan, 'request': 29},
          },
          {
            'after_proof': {...proof, 'challenge': '02' * 32},
          },
          {'result': summary},
        ];
        var rows = valid;
        var checks = 0;
        final runner = ProcessProvisioningRunner(
          root.path,
          root,
          fileDigest: (f) async =>
              pins[f.path.substring(root.path.length + 1)]!,
          startProcess: (python, args) {
            if (startup) {
              expect(args, contains('${root.path}/tools/authority_startup.py'));
            } else if (peer) {
              expect(args, contains('${root.path}/tools/peer_inspection.py'));
            } else {
              expect(args, contains('--report'));
            }
            if (args.contains('--check-image')) {
              checks++;
              return Process.start('/usr/bin/python3', [
                '-c',
                'import sys,json;json.load(sys.stdin);print(sys.argv[1])',
                jsonEncode({'compatible': true}),
              ]);
            }
            return Process.start('/usr/bin/python3', [
              '-c',
              'import sys;sys.stdin.read();print(sys.argv[1])',
              (startup
                      ? [
                          rows.first,
                          {'startup': startupFrame},
                          ...rows.skip(1),
                        ]
                      : rows)
                  .map(jsonEncode)
                  .join('\n'),
            ]);
          },
        );
        expect(
          peer
              ? await runner.supportsPeerInspection(guide)
              : await runner.supportsReportInspection(guide),
          isTrue,
        );
        expect(checks, 2);
        if (startup) {
          expect(await runner.selectPeerInspection([guide]), same(guide));
          expect(await runner.selectPeerInspection([]), isNull);
          expect(
            await runner.selectPeerInspection([
              BenchDefinition.fromSnapshot(
                await rootBundle.loadString(BenchDefinition.reportAsset),
              ),
              guide,
            ]),
            same(guide),
          );
        }
        expect(
          (await runner.readReport(
            fixtures.actor,
            read,
            key,
          ))['classification'],
          'unknown',
        );
        final blank = sha256
            .convert(List<int>.filled((peer ? 6 : 3) * 4096, 0xff))
            .toString();
        rows = [
          valid[0],
          {
            'scan': 1,
            'frame': {...scan, 'state': 'blank', 'sha256': blank},
          },
          {
            'scan': 2,
            'frame': {
              ...scan,
              'request': 29,
              'state': 'blank',
              'sha256': blank,
            },
          },
          valid[3],
          {
            'result': {...summary, 'classification': 'blank', 'sha256': blank},
          },
        ];
        if (startup) {
          await expectLater(
            runner.readReport(fixtures.actor, read, key),
            throwsA(isA<ProvisioningFailure>()),
          );
        } else {
          expect(
            (await runner.readReport(
              fixtures.actor,
              read,
              key,
            ))['classification'],
            'blank',
          );
        }
        for (final bad in <List<Json>>[
          if (startup)
            [
              ...valid.take(4),
              {
                'result': {
                  ...summary,
                  'startup': {'worker_stack_free_bytes': 0},
                },
              },
            ],
          valid.sublist(1),
          [
            valid[0],
            valid[1],
            {'scan': 2, 'frame': scan},
            ...valid.skip(3),
          ],
          [
            valid[0],
            valid[1],
            {
              'scan': 2,
              'frame': {...scan, 'request': 29, 'sha256': '99' * 32},
            },
            ...valid.skip(3),
          ],
          [
            ...valid.take(4),
            {
              'result': {...summary, 'classification': 'blank'},
            },
          ],
          [
            ...valid.take(3),
            {
              'after_proof': {...proof, 'boot': 'aa' * 16},
            },
            valid.last,
          ],
          [
            valid[0],
            {
              'scan': 1,
              'frame': {...scan, 'state': 'blank'},
            },
            {
              'scan': 2,
              'frame': {...scan, 'state': 'blank', 'request': 29},
            },
            valid[3],
            {
              'result': {...summary, 'classification': 'blank'},
            },
          ],
        ]) {
          rows = bad;
          await expectLater(
            runner.readReport(fixtures.actor, read, key),
            throwsA(isA<ProvisioningFailure>()),
          );
        }
        await expectLater(
          runner.readReport(
            fixtures.actor,
            admit(definition.builds.first),
            key,
          ),
          throwsA(isA<BenchBlocked>()),
        );
      },
    );
  }

  test(
    'RTC2 runner validates boot, build, signed identity and timed waits',
    () async {
      final guide = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(BenchDefinition.rtc2Asset),
      );
      final root = await Directory.systemTemp.createTemp('rtc2-contract-');
      addTearDown(() => root.delete(recursive: true));
      for (final lock in [
        'usb-provisioning.lock.json',
        'control-storage.lock.json',
      ]) {
        await File('vendor/$lock').copy('${root.path}/$lock');
      }
      final pins = {
        ...ProcessProvisioningRunner.pins,
        ...ProcessProvisioningRunner.controlPins,
        ...guide.runnerFiles,
      };
      final read = admit(guide.builds.first, guide: guide);
      final key = '04${'11' * 64}';
      final proof = <String, dynamic>{
        'state': 'ready',
        'busy': false,
        'failed': false,
        'device_id': read.device.id,
        'serial': read.device.serial,
        'article_id': read.article.articleId,
        'article_revision_id': read.article.id,
        'role': read.build.role,
        'build': read.build.source,
        'hardware': read.device.hardwareUid,
        'boot': '22' * 16,
        'public_key': key,
        'challenge': '33' * 32,
        'signature': '44' * 64,
      };
      final frame = <String, dynamic>{
        'type': 'rtc2_observation',
        'role': read.build.role,
        'build': read.build.source,
        'hardware': read.device.hardwareUid,
        'boot': proof['boot'],
        'state': 2,
        'waits': 1,
        'longest_wait_ticks': 3,
      };
      final summary = <String, dynamic>{
        'definition': 'c83-rtc2-observation.v2',
        'mode': 'quick',
        'outcome': 'observed',
        'role': read.build.role,
        'source': read.build.source,
        'artifact': read.build.artifact,
        'wait_path_observed': true,
        'host_relative_rate_error_ppb': [-100, 200],
        'full_temperature_rate_bound': 'unqualified',
      };
      final endProof = {...proof, 'challenge': '55' * 32};
      final start = {
        'command': 'rtc2-sample',
        'frame': frame,
        'before_ns': 20,
        'ticks': 10,
      };
      final end = {
        'command': 'rtc2-idle',
        'frame': {...frame, 'waits': 6},
        'after_ns': 6000000020,
        'ticks': 6154,
      };
      final valid = <Json>[
        {'start': {}},
        {'before_proof': proof},
        {
          'command': 'rtc2-sample',
          'frame': {...frame, 'state': 1},
        },
        start,
        end,
        {'after_proof': endProof},
        {'result': summary},
      ];
      List<dynamic> rows = valid;
      int exitCode = 0;
      final runner = ProcessProvisioningRunner(
        root.path,
        root,
        fileDigest: (file) async =>
            pins[file.path.substring(root.path.length + 1)]!,
        startProcess: (path, args) {
          expect(args, ['-B', '${root.path}/tools/rtc2_observe.py', 'quick']);
          return Process.start('/usr/bin/python3', [
            '-c',
            'import sys; sys.stdin.read(); print(sys.argv[1]); sys.exit(int(sys.argv[2]))',
            rows.map(jsonEncode).join('\n'),
            exitCode.toString(),
          ]);
        },
      );
      expect(
        (await runner.readRtc2(fixtures.actor, read, key))['outcome'],
        'passed',
      );
      for (final bad in <List<dynamic>>[
        [
          {'start': {}},
        ],
        [...valid.take(4), 1, ...valid.skip(5)],
        [
          ...valid.take(6),
          {
            'result': {...summary, 'source': '0' * 64},
          },
        ],
        [
          ...valid.take(5),
          {
            'after_proof': {...endProof, 'hardware': 'ff' * 8},
          },
          valid.last,
        ],
        [
          ...valid.take(5),
          {'after_proof': proof},
          valid.last,
        ],
        [
          ...valid.take(4),
          {
            'frame': {...frame, 'state': 4},
          },
          ...valid.skip(5),
        ],
        [
          ...valid.take(4),
          {...end, 'frame': frame},
          ...valid.skip(5),
        ],
        [
          ...valid.take(6),
          {
            'result': {
              ...summary,
              'host_relative_rate_error_ppb': [10, 1],
            },
          },
        ],
      ]) {
        rows = bad;
        await expectLater(
          runner.readRtc2(fixtures.actor, read, key),
          throwsA(isA<ProvisioningFailure>()),
        );
      }
      exitCode = 1;
      const reason = 'No positive System ON idle wait was observed';
      rows = [
        {
          'result': {'outcome': 'interrupted', 'error': reason},
        },
      ];
      final interrupted = await runner.readRtc2(fixtures.actor, read, key);
      expect(interrupted['outcome'], 'interrupted');
      expect(interrupted['error'], reason);
      rows = [
        {'start': {}},
      ];
      await expectLater(
        runner.readRtc2(fixtures.actor, read, key),
        throwsA(isA<ProvisioningFailure>()),
      );
    },
  );
  test(
    'key runner requires every lifecycle result and rejects signature data',
    () async {
      final guide = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(BenchDefinition.cryptoKeysAsset),
      );
      final root = await Directory.systemTemp.createTemp('keys-contract-');
      addTearDown(() => root.delete(recursive: true));
      for (final lock in [
        'usb-provisioning.lock.json',
        'control-storage.lock.json',
      ]) {
        await File('vendor/$lock').copy('${root.path}/$lock');
      }
      final pins = {
        ...ProcessProvisioningRunner.pins,
        ...ProcessProvisioningRunner.controlPins,
        ...guide.runnerFiles,
      };
      final read = admit(guide.builds.first, guide: guide);
      final key = '04${'11' * 64}';
      final proof = <String, dynamic>{
        'state': 'ready',
        'busy': false,
        'failed': false,
        'device_id': read.device.id,
        'serial': read.device.serial,
        'article_id': read.article.articleId,
        'article_revision_id': read.article.id,
        'role': read.build.role,
        'build': read.build.source,
        'hardware': read.device.hardwareUid,
        'boot': '22' * 16,
        'public_key': key,
        'challenge': '33' * 32,
        'signature': '44' * 64,
      };
      final frame = <String, dynamic>{
        'v': 1,
        'id': 8,
        'ok': true,
        'type': 'crypto_keys',
        'role': read.build.role,
        'build': read.build.source,
        'hardware': read.device.hardwareUid,
        'boot': proof['boot'],
        'run_id': 1,
        'state': 'passed',
        'cancel_requested': false,
        'identity_signature': true,
        'agreement': true,
        'exhaustion': true,
        'stale_rejected': true,
        'cleaned': true,
        'stack_free_words': 777,
      };
      final valid = <String, dynamic>{
        'outcome': 'passed',
        'before_proof': proof,
        'after_proof': {...proof, 'challenge': '55' * 32},
        'frame': frame,
        'host_elapsed_ms': 42,
      };
      var returned = valid;
      final runner = ProcessProvisioningRunner(
        root.path,
        root,
        fileDigest: (file) async =>
            pins[file.path.substring(root.path.length + 1)]!,
        startProcess: (path, args) {
          expect(args, ['-B', '${root.path}/tools/crypto_probe.py', '--keys']);
          return Process.start('/usr/bin/python3', [
            '-c',
            'import sys; sys.stdin.read(); print(sys.argv[1])',
            jsonEncode(returned),
          ]);
        },
      );
      expect(await runner.readCryptoProbe(fixtures.actor, read, key), valid);
      for (final name in [
        'identity_signature',
        'agreement',
        'exhaustion',
        'stale_rejected',
        'cleaned',
      ]) {
        returned = {
          ...valid,
          'frame': {...frame, name: false},
        };
        await expectLater(
          runner.readCryptoProbe(fixtures.actor, read, key),
          throwsA(isA<ProvisioningFailure>()),
        );
      }
      returned = {
        ...valid,
        'frame': {...frame, 'signature': 'must not escape'},
      };
      await expectLater(
        runner.readCryptoProbe(fixtures.actor, read, key),
        throwsA(isA<ProvisioningFailure>()),
      );
      returned = {
        ...valid,
        'frame': {...frame, 'type': 'crypto_probe'},
      };
      await expectLater(
        runner.readCryptoProbe(fixtures.actor, read, key),
        throwsA(isA<ProvisioningFailure>()),
      );
    },
  );
  test(
    'startup runner binds result to exact selection and signed proofs',
    () async {
      final guide = BenchDefinition.fromSnapshot(
        await rootBundle.loadString(BenchDefinition.startupDiagnosticsAsset),
      );
      final root = await Directory.systemTemp.createTemp('startup-contract-');
      addTearDown(() => root.delete(recursive: true));
      for (final lock in [
        'usb-provisioning.lock.json',
        'control-storage.lock.json',
      ]) {
        await File('vendor/$lock').copy('${root.path}/$lock');
      }
      final pins = {
        ...ProcessProvisioningRunner.pins,
        ...ProcessProvisioningRunner.controlPins,
        ...guide.runnerFiles,
      };
      final read = admit(guide.builds.first, guide: guide);
      final key = '04${'11' * 64}';
      final proof = <String, dynamic>{
        'state': 'ready',
        'busy': false,
        'failed': false,
        'device_id': read.device.id,
        'serial': read.device.serial,
        'article_id': read.article.articleId,
        'article_revision_id': read.article.id,
        'role': read.build.role,
        'build': read.build.source,
        'hardware': read.device.hardwareUid,
        'boot': '22' * 16,
        'public_key': key,
        'challenge': '33' * 32,
        'signature': '44' * 64,
      };
      final after = {...proof, 'challenge': '55' * 32};
      final frame = <String, dynamic>{
        'v': 1,
        'ok': true,
        'type': 'tests',
        'role': read.build.role,
        'build': read.build.source,
        'run_id': 1,
        'running': false,
        'results': [
          for (final id in BenchSession.startupChecks.skip(1))
            {'id': id, 'result': 'passed'},
        ],
      };
      final valid = <String, dynamic>{
        'selection': 'all',
        'outcome': 'passed',
        'before_proof': proof,
        'after_proof': after,
        'frame': frame,
        'error': null,
      };
      var returned = valid;
      final runner = ProcessProvisioningRunner(
        root.path,
        root,
        fileDigest: (file) async =>
            pins[file.path.substring(root.path.length + 1)]!,
        startProcess: (path, args) {
          expect(args, ['-B', '${root.path}/tools/startup_diagnostics.py']);
          return Process.start('/usr/bin/python3', [
            '-c',
            'import sys; sys.stdin.read(); print(sys.argv[1])',
            jsonEncode(returned),
          ]);
        },
      );
      expect(
        await runner.readStartupDiagnostics(fixtures.actor, read, key, 'all'),
        valid,
      );
      for (final change in [
        {'before_proof': null},
        {'after_proof': null},
        {'frame': null},
        {
          'before_proof': {...proof, 'public_key': 'bad'},
        },
        {
          'after_proof': {...after, 'boot': '66' * 16},
        },
        {
          'after_proof': {...after, 'challenge': proof['challenge']},
        },
        {
          'frame': {...frame, 'running': true},
        },
        {
          'frame': {...frame, 'run_id': 0},
        },
        {
          'frame': {...frame, 'role': 'Core'},
        },
        {
          'frame': {...frame, 'results': []},
        },
        {
          'frame': {
            ...frame,
            'results': [
              for (final id in BenchSession.startupChecks.skip(1))
                {'id': id, 'result': 'not_run'},
            ],
          },
        },
      ]) {
        returned = {...valid, ...change};
        await expectLater(
          runner.readStartupDiagnostics(fixtures.actor, read, key, 'all'),
          throwsA(isA<ProvisioningFailure>()),
        );
      }
      returned = {
        'selection': 'all',
        'outcome': 'failed',
        'frame': frame,
        'error': 'device failed',
      };
      expect(
        (await runner.readStartupDiagnostics(
          fixtures.actor,
          read,
          key,
          'all',
        ))['outcome'],
        'failed',
      );
      returned = {...valid, 'selection': 'clock'};
      await expectLater(
        runner.readStartupDiagnostics(fixtures.actor, read, key, 'all'),
        throwsA(isA<ProvisioningFailure>()),
      );
      await expectLater(
        runner.readStartupDiagnostics(fixtures.actor, read, key, 'bad'),
        throwsFormatException,
      );
    },
  );
}
