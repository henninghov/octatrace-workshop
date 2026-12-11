import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:octatrace_workshop/domain/bench_definition.dart';
import 'package:octatrace_workshop/domain/registry.dart';
import 'package:octatrace_workshop/main.dart' as entry;
import 'package:octatrace_workshop/ui/workshop_app.dart';

void main() {
  testWidgets('bootstrap shows login before any account or hardware access', (
    tester,
  ) async {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel('com.llfbandit.app_links/events'),
          (call) async => null,
        );
    await tester.runAsync(() async => entry.main());
    await tester.pumpAndSettle();
    expect(find.text('Welcome to the bench.'), findsOneWidget);
    expect(find.text('Send sign-in link'), findsOneWidget);
    final controller = tester
        .widget<WorkshopApp>(find.byType(WorkshopApp))
        .controller;
    // SDK worker-isolate teardown must run in the real async zone, rather
    // than wait on fake-clock microtasks from inside runAsync.
    if (controller != null) {
      final bench = controller.benchFactory!('test-account');
      expect(bench.definition.guide['revision'], 2);
      if (const bool.fromEnvironment('VERIFY_PEER_BUNDLE')) {
        expect(
          bench.peerInspectionDefinition?.snapshotDigest,
          BenchDefinition.peerInspectionDigest,
        );
      }
      if (const bool.fromEnvironment('VERIFY_AUTHORITY_STARTUP_BUNDLE')) {
        expect(
          bench.peerInspectionDefinition?.snapshotDigest,
          BenchDefinition.peerStartupDigest,
        );
      }
      if (const bool.fromEnvironment('VERIFY_C885_SETUP_BUNDLES')) {
        expect(
          bench.coreSetupReadbackDefinition?.snapshotDigest,
          BenchDefinition.coreSetupReadbackDigest,
        );
      }
      expect(controller.useFirmwareCatalogue, isTrue);
      for (final role in ['Link', 'Core']) {
        final article = ArticleRevision.fromJson({
          'id': 'revision',
          'article_id': 'article',
          'code': role.toUpperCase(),
          'name': role,
          'role': role,
          'revision': 1,
          'case_version': '1',
          'parts': [],
        });
        final device = DeviceRecord.fromJson({
          'id': 'synthetic-device',
          'serial': 'D000000000001',
          'article_revision_id': article.id,
          'provisioning_state': 'provisioned',
        });
        final update = controller.claimedUpdateFactory!(
          'test-account',
          device,
          article,
          () => true,
        );
        expect(update.usesCatalogue, isTrue);
        expect(update.guide['revision'], 1);
        expect(update.guide.containsKey('after_source'), isFalse);
        expect(update.guide.containsKey('after_artifact'), isFalse);
      }
      await tester.runAsync(() async {
        controller.dispose();
        await controller.closed;
      });
    }
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pump();
  });
}
