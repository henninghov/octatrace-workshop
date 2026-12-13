import 'dart:convert';

import 'package:crypto/crypto.dart';

import 'provisioning.dart';
import 'registry.dart';

typedef BenchBuild = ({
  String role,
  String version,
  String source,
  String artifact,
});

/// Catalog text is display data. Only locally reviewed bytes can bind a runner.
final class BenchDefinition {
  static const asset = 'assets/bench/provisioned-identity.v2.json';
  static const legacyAsset = 'assets/bench/provisioned-identity.v1.json';
  static const startupDiagnosticsAsset =
      'assets/bench/startup-diagnostics.v1.json';
  static const startupDiagnosticsDigest =
      '42e13ec4125c88308b276ecf98419b6629c7e19bcb216c57910adc5e53dade93';
  static const cryptoProbeAsset = 'assets/bench/c83-crypto-probe.v1.json';
  static const cryptoProbeDigest =
      '8b6556365aab49f9deb65f9ee87cf59029919a41ab9dc2bbf1584c457fdf3dec';
  static const pairedAsset =
      'assets/bench/c83-permanent-peer-handshake.v1.json';
  static const recoveryAsset = 'assets/bench/c83-temporary-recovery.v1.json';
  static const recoveryKey = 'c83-temporary-recovery-device';
  static const recoveryDigest =
      '2683c92c808858fdb722c55ab0df10b5712143f85dea10e4736b9e6809f7b8ff';
  static bool isPairedKey(Object? key) =>
      key == 'c83-permanent-peer-handshake-device' || key == recoveryKey;
  static const pairedDigest =
      '0292bff31887e676c12bb978f404c1a41fb52fdec98d2992c07f45289b9e2459';
  static const authorityAsset =
      'assets/bench/c852-authority-inspection.v1.json';
  static const coreSetupReadbackAsset =
      'assets/bench/c8851-core-setup-readback.v2.json';
  static const legacyCoreSetupReadbackAsset =
      'assets/bench/c8851-core-setup-readback.v1.json';
  static const coreSetupReadbackKey = 'c8851-core-setup-readback-device';
  static const coreSetupReadbackDigest =
      'd054396e6631fc7277f80171606aa2603d8f96a6109531033ac734a034edfa92';
  static const legacyCoreSetupReadbackDigest =
      '210567a46bafc88b4597c155241c03badc82171e4c8475e7e37e617b7fb6474b';
  static const factoryAuthorityAsset =
      'assets/bench/c883-factory-authority-inspection.v1.json';
  static const factoryAuthorityDigest =
      'f4f72a0518a0fd33d94ff7c20a2c9223ec602565f337646c4be085a6f1e6bb8a';
  static const authorityPreparationAsset =
      'assets/bench/c853-authority-preparation.v1.json';
  static const authorityPreparationKey = 'c853-authority-preparation-device';
  static const authorityPreparationDigest =
      '8496d7d4ff9aa7b9a49220405e110cd02b693f7eefaa353d5115c9b7add00cc1';
  static const reportAsset = 'assets/bench/c862-report-inspection.v1.json';
  static const reportKey = 'c862-report-inspection-device';
  static const reportDigest =
      '8dae7a279f32e159a1bd47854818a1dd9b4bd6b9c5eeb1b154eae7c5c1fac7a2';
  static const peerInspectionAsset =
      'assets/bench/c865-peer-inspection.v1.json';
  static const peerInspectionKey = 'c865-peer-inspection-device';
  static const peerInspectionDigest =
      '5706fdd60d182f7b8ba870da1f6156e71f3f94e915446ecac68bf56c584836a7';
  static const peerStartupAsset = 'assets/bench/c865-peer-inspection.v2.json';
  static const peerStartupDigest =
      'edbce8eb731fe8930e9825e73275570a0a157d064403daf4d10e7f50f8a8caba';
  static const c884LinkUpdateAsset =
      'assets/bench/c865-peer-inspection.v3.json';
  static const c884LinkUpdateDigest =
      '692f33762b165a49fc8d28b6b65247e31120c96a90559ed74ad4f7d2133788aa';
  static const c885LinkUpdateAsset =
      'assets/bench/c865-peer-inspection.v4.json';
  static const c885LinkUpdateDigest =
      'f0b33a5dfed39cea374c995a6df95d3481a6382dc08ad44a32ed2dabbcb06bbc';
  static const coreReworkUpdateAsset =
      'assets/bench/c865-peer-inspection.v5.json';
  static const coreReworkUpdateDigest =
      'af7e92876bcbe3fc4edaaf4425cc6febacb9f31710844e5b690f8e68fe06cb07';
  static const d002ReviewUpdateAsset =
      'assets/bench/c865-peer-inspection.v7.json';
  static const d002ReviewUpdateDigest =
      'c48d7e4ab86872ddb739c0a31066e86547ce8235f7d2e255196dc9bc49364771';
  static const authorityKey = 'c852-authority-inspection-device';
  static const authorityDigest =
      'dbf267bcc97f61a4bbf6734fc9dd1c888162fbdd5c304d7d44f468e7678074fa';
  static const rtc2Asset = 'assets/bench/c83-rtc2-observation.v2.json';
  static const legacyRtc2Asset = 'assets/bench/c83-rtc2-observation.v1.json';
  static const legacyRtc2Digest =
      '2c2699434f6701f892cb0ff1c3c787f959fdca5596d97c4c53593eafab903e9a';
  static const rtc2Digest =
      '9e5e3ad9bcd63c01bf36b16be0a0f434f52d4f535579a18ae9b4e2e6e1461c73';
  static const cryptoKeysAsset = 'assets/bench/c83-crypto-keys.v1.json';
  static const cryptoKeysDigest =
      '72ccaaaad4c892905bf0a55d36d6f0584a5b20659392ff632c832f306571e37c';
  static const cryptoReentryAsset = 'assets/bench/c83-crypto-reentry.v1.json';
  static const cryptoReentryDigest =
      'e14d4d3aaa7310d5ac9da100e76f91a1a61309a531b3043f81d4c7d625b2f889';
  static const inspectionAsset = 'assets/bench/credential-inspection.v1.json';
  static const inspectionV2Asset = 'assets/bench/credential-inspection.v2.json';
  static const updateIdentityAsset = 'assets/bench/update-identity.v1.json';
  static const readinessAsset = 'assets/bench/credential-readiness.v2.json';
  static const legacyReadinessAsset =
      'assets/bench/credential-readiness.v1.json';
  static const deliveryAsset = 'assets/bench/credential-delivery.v1.json';
  static const installationAsset =
      'assets/bench/credential-installation.v2.json';
  static const installationV3Asset =
      'assets/bench/credential-installation.v3.json';
  static const intentStopAsset = 'assets/bench/credential-intent-stop.v2.json';
  static const preparationAsset = 'assets/bench/credential-preparation.v2.json';
  static const legacyDigest =
      '81bbd6890809bb4ffa8c9ee283d7003c5f3cf2404a8b21fdc56d3d2e39220356';
  static const digest =
      '770caed1b53288ac327900b50930e3555ed0a3d9068e2e2b61ab3441e3a9da1b';
  static const inspectionDigest =
      'f49a91ec168090155f258c3a04636580cfa5f3fc7fbeb9f90949f203c92f48b4';
  static const inspectionV2Digest =
      'b128b5f3d21922a1522dcc01ae4403da3d1456da3248bf55e07bce583f5da94f';
  static const updateIdentityDigest =
      'a501ad7f44e0d2e5f169c55f2b746a4cef6c83bbbf02bf1ac713f6e52b6e07d4';

  static const readinessDigest =
      'd74c1e354ebdde8789c1c20edb2f5b9b3c10e18747bd2020e1b1625c6b326eff';
  static const deliveryDigest =
      '862ff3465ff13721a7976afcd11d9fe2d6ca9cb21775a21572d9365eca71dc9d';

  static const installationDigest =
      '3d9ae1f7803f294431922ba559ffc65ad9013d8456b4d5b67a9a832757f57e1d';
  static const intentStopDigest =
      '5d07f3e795e4858d44991db91429e69f45d4cfbc09bfed10418e669245e5b813';
  static const preparationDigest =
      '072e00b2d37e1ae0330f928a077b5069e83decea6f12ff581963096910332a76';
  static const readinessV2Digest =
      'abc1bc246be4dbeb57635f804eaac876f4cc3095b917c477ec43beb47ba738ca';
  static const installationV2Digest =
      'b7ab4f4539822f7ce1a6d357730f228a9fb47754a19ec9c75c9d026db1fd6b8e';
  static const installationV3Digest =
      '8a4a5dff76b0cbb554a3d4f9854689fff9b243852eb6ba2f6d58e8b92b9b32fc';
  static const intentStopV2Digest =
      'af1804d8c29914dc4a2ef5d7c14eeb9348667bfecd55bda372696842f77870a9';
  static const preparationV2Digest =
      'eae38c388ceded16f59ad693f9fd201ec32cc7966c09ab67eb6d342e85a467e1';

  BenchDefinition.fromSnapshot(this.snapshot)
    : snapshotDigest = sha256.convert(utf8.encode(snapshot)).toString() {
    if (snapshotDigest != startupDiagnosticsDigest &&
        snapshotDigest != cryptoProbeDigest &&
        snapshotDigest != cryptoReentryDigest &&
        snapshotDigest != pairedDigest &&
        snapshotDigest != recoveryDigest &&
        snapshotDigest != authorityDigest &&
        !observesCoreSetup &&
        snapshotDigest != factoryAuthorityDigest &&
        snapshotDigest != reportDigest &&
        snapshotDigest != peerInspectionDigest &&
        snapshotDigest != peerStartupDigest &&
        snapshotDigest != c884LinkUpdateDigest &&
        snapshotDigest != c885LinkUpdateDigest &&
        snapshotDigest != coreReworkUpdateDigest &&
        snapshotDigest != d002ReviewUpdateDigest &&
        snapshotDigest != authorityPreparationDigest &&
        snapshotDigest != rtc2Digest &&
        snapshotDigest != legacyRtc2Digest &&
        snapshotDigest != cryptoKeysDigest &&
        snapshotDigest != digest &&
        snapshotDigest != legacyDigest &&
        snapshotDigest != inspectionDigest &&
        snapshotDigest != inspectionV2Digest &&
        snapshotDigest != updateIdentityDigest &&
        snapshotDigest != readinessDigest &&
        snapshotDigest != deliveryDigest &&
        snapshotDigest != installationDigest &&
        snapshotDigest != intentStopDigest &&
        snapshotDigest != preparationDigest &&
        snapshotDigest != readinessV2Digest &&
        snapshotDigest != installationV2Digest &&
        snapshotDigest != installationV3Digest &&
        snapshotDigest != intentStopV2Digest &&
        snapshotDigest != preparationV2Digest) {
      throw const FormatException(
        'Unknown bench definition revision or digest',
      );
    }
  }

  final String snapshot;
  final String snapshotDigest;
  bool get observesCoreSetup =>
      snapshotDigest == coreSetupReadbackDigest ||
      snapshotDigest == legacyCoreSetupReadbackDigest;
  bool get observesAuthorityStartup =>
      snapshotDigest == peerStartupDigest ||
      snapshotDigest == c884LinkUpdateDigest ||
      snapshotDigest == c885LinkUpdateDigest ||
      snapshotDigest == coreReworkUpdateDigest ||
      snapshotDigest == d002ReviewUpdateDigest;
  bool get checksCredentialAfterRestart {
    final data = guide;
    return {
          'c82-credential-startup-device',
          'c823-credential-installation-device',
          'c823-credential-intent-stop-device',
          'c823-credential-preparation-device',
        }.contains(data['key']) &&
        data['steps'][4]['evaluation'] == 'automatic';
  }

  bool get isFactoryAuthorityInspection =>
      snapshotDigest == authorityDigest ||
      snapshotDigest == factoryAuthorityDigest;
  // Return a new view so edits by a caller cannot change the reviewed snapshot.
  Json get guide => jsonDecode(snapshot) as Json;

  List<BenchBuild> get builds => [
    for (final b in guide['builds'] as List)
      (
        role: b['role'] as String,
        version: b['version'] as String,
        source: b['source'] as String,
        artifact: b['artifact'] as String,
      ),
  ];

  Map<String, String> get runnerFiles {
    final pins = guide['runner'] as Json;
    return {
      'tools/provision.py': pins['source_sha256'] as String,
      'tools/bench.py': pins['transport_sha256'] as String,
      'tools/provision_platform.py': pins['discovery_sha256'] as String,
      'usb-provisioning.lock.json': pins['usb_lock_sha256'] as String,
      'control-storage.lock.json': pins['control_lock_sha256'] as String,
      if (pins['additional_files'] != null)
        ...(pins['additional_files'] as Map).cast<String, String>(),
    };
  }

  ProvisionedIdentityRead admit({
    required DeviceRecord device,
    required ArticleRevision article,
    required UsbTarget target,
    required BenchBuild build,
  }) {
    if (device.state != 'provisioned' ||
        device.revisionId != article.id ||
        device.hardwareUid != target.hardware ||
        target.mode != 'app' ||
        article.role != build.role ||
        !builds.contains(build)) {
      throw const ProvisioningFailure(
        'Blocked: device, USB target or build differs from the identity procedure.',
      );
    }
    return ProvisionedIdentityRead._(this, device, article, build);
  }
}

final class ProvisionedIdentityRead {
  const ProvisionedIdentityRead._(
    this.definition,
    this.device,
    this.article,
    this.build,
  );
  final BenchDefinition definition;
  final DeviceRecord device;
  final ArticleRevision article;
  final BenchBuild build;

  Json get parameters => {
    'hardware': device.hardwareUid,
    'source': build.source,
    'role': build.role,
  };

  Json inspectionParameters(String publicKey) => {
    ...parameters,
    'artifact': build.artifact,
    'public_key': publicKey,
    'device_id': device.id,
    'serial': device.serial,
    'article_id': article.articleId,
    'article_revision_id': article.id,
  };

  /// Python already validated the frame and bound the hardware, role and source.
  /// A valid P1 frame may describe an empty board or another registry record.
  void checkRegistryIdentity(Json frame) {
    if (frame['state'] != 'ready' ||
        frame['busy'] != false ||
        frame['failed'] != false ||
        frame['device_id'] != device.id ||
        frame['serial'] != device.serial ||
        frame['article_id'] != article.articleId ||
        frame['article_revision_id'] != article.id) {
      throw const ProvisioningFailure(
        'Identity read did not confirm the selected provisioned record.',
      );
    }
  }
}
