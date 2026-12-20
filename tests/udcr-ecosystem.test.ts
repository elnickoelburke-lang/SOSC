import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { signIntegrationPackageManifest } from '../src/core/discovery/index.js';
import { SoSCPlatform } from '../src/core/index.js';

test('Universal Device Capability Registry (UDCR): OEM VID/PID identification, strict 5-stage lifecycle enforcement, and Android DO/PO admin report', async () => {
  const platform = new SoSCPlatform();
  await platform.initialize();

  try {
    // 1. Sighting a Zebra USB scanner (VID 0x05E0, PID 0x1200) -> detected + identified ONLY (never connected/operational!)
    const zebra = await platform.udcr.ingestDiscoveredDevice({
      deviceId: 'dev.usb.zebra.01',
      displayName: 'Zebra USB Scanner',
      discoverySource: 'web_usb',
      usbVendorId: 0x05e0,
      usbProductId: 0x1200,
      interfaces: ['usb', 'hid'],
      endpointUri: 'usb://05e0:1200',
    });
    assert.equal(zebra.manufacturer, 'Zebra Technologies');
    assert.equal(zebra.oemFamily, 'zebra');
    assert.equal(zebra.highestVerifiedStage, 'identified');
    assert.equal(zebra.stageMatrix.permitted.verified, false);
    assert.equal(zebra.stageMatrix.connected.verified, false);
    assert.equal(zebra.stageMatrix.operational.verified, false);

    // 2. Attempting to jump directly from `identified` to `operational` MUST fail closed!
    await assert.rejects(
      () =>
        platform.udcr.advanceVerificationStage({
          deviceId: 'dev.usb.zebra.01',
          stage: 'operational',
          method: 'illegal_skip',
          detail: 'Should fail without permitted & connected',
        }),
      /prerequisite stage "permitted"/i
    );

    // 3. Sequential verification: permitted -> connected -> operational succeeds cleanly
    await platform.udcr.advanceVerificationStage({
      deviceId: 'dev.usb.zebra.01',
      stage: 'permitted',
      method: 'webusb_user_grant',
      detail: 'Operator granted USB interface access',
      ownershipScope: 'standard_app',
      grantedPermissions: ['usb:interface:0'],
    });
    await platform.udcr.advanceVerificationStage({
      deviceId: 'dev.usb.zebra.01',
      stage: 'connected',
      method: 'usb_claim_interface',
      detail: 'USB HID endpoint claimed',
      latencyMs: 4,
    });
    const operational = await platform.udcr.advanceVerificationStage({
      deviceId: 'dev.usb.zebra.01',
      stage: 'operational',
      method: 'hid_report_roundtrip',
      detail: 'Verified live HID report read',
      capabilities: ['cap.zebra.barcode.read'],
    });
    assert.equal(operational.highestVerifiedStage, 'operational');
    assert.equal(operational.compatibilityStatus, 'fully_compatible');

    // 4. Android DevicePolicyManager report distinguishes Device Owner vs Profile Owner & ungranted permissions
    const androidRec = await platform.udcr.ingestAndroidAdminReport({
      deviceId: 'dev.android.pixel-09',
      displayName: 'Pixel 9 Managed Node',
      manufacturer: 'Google',
      model: 'Pixel 9',
      deviceOwnerVerified: true,
      profileOwnerVerified: false,
      orgOwnedWorkProfileVerified: false,
      grantedPermissions: ['android.permission.BLUETOOTH_SCAN', 'android.permission.NFC'],
      missingPermissions: ['android.permission.READ_PRIVILEGED_PHONE_STATE'],
      omapiSupported: true,
    });
    assert.equal(androidRec.permissionsAndOwnership.scope, 'device_owner');
    assert.equal(androidRec.permissionsAndOwnership.deviceOwnerVerified, true);
    assert.equal(androidRec.permissionsAndOwnership.profileOwnerVerified, false);
    assert.equal(androidRec.permissionsAndOwnership.missingPermissions.length, 1);
    assert.equal(androidRec.highestVerifiedStage, 'permitted');
  } finally {
    await platform.close();
  }
});

test('Global Manufacturer & Hardware Capability Registry (MHCR): 9-sector reference catalogue, Ed25519 signed package verification, and Integration Resolver', async () => {
  const platform = new SoSCPlatform();
  await platform.initialize();

  try {
    const overview = platform.ecosystemRegistry.getOverviewSnapshot();
    assert.ok(overview.totalManufacturers >= 15);
    assert.ok(overview.sdkFreeCapableCount >= 15);

    // 1. Integration Resolver prioritizes SDK-free open-protocol routes in UPF (e.g. Siemens Modbus/MQTT/HTTP)
    const upfIds = platform.upf.listAdapters().map((a) => a.protocolId);
    const siemensRes = platform.ecosystemRegistry.resolveIntegration(
      { manufacturerQuery: 'Siemens' },
      upfIds
    );
    assert.equal(siemensRes.recommendedPathway, 'open_protocol_direct');
    assert.ok(siemensRes.openProtocolRoutes.some((r) => r.upfProtocolId === 'serial_modbus_rtu' && r.readyInUpf));

    // 2. Dynamic runtime registration of a new manufacturer reference (no rebuild required!)
    await platform.ecosystemRegistry.registerReference({
      manufacturerId: 'omron_robotics',
      name: 'OMRON Industrial Automation',
      sector: 'industrial_automation',
      usbVendorIds: ['0x0590'],
      accessRoutes: ['open_protocol', 'public_sdk'],
      sdkCatalogue: [
        {
          name: 'OMRON Sysmac / OPC-UA Interface',
          portalUrl: 'https://industrial.omron.com',
          licensing: 'partner_agreement',
          deploymentTier: 'downloadable_integration_package',
          notes: 'Registered dynamically via remote reference sync.',
        },
      ],
      protocolCatalogue: [
        { protocolName: 'Modbus-RTU', upfProtocolId: 'serial_modbus_rtu', osiLayer: 2, requiresProprietarySdk: false },
      ],
      driverCatalogue: [{ driverName: 'Standard Ethernet / Serial', platform: 'cross_platform', requiresNativeInstall: false }],
      capabilityCatalogue: ['omron_plc_poll'],
      supportsSdkFreeCommunication: true,
    });
    const omronRes = platform.ecosystemRegistry.resolveIntegration({ usbVendorId: '0x0590' }, upfIds);
    assert.equal(omronRes.matchedManufacturers.length, 1);
    assert.equal(omronRes.recommendedPathway, 'open_protocol_direct');

    // 3. Cryptographically signed Integration Package verification (valid passes; tampered fails closed!)
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const privPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

    const baseManifest = {
      packageId: 'pkg.siemens.modbus-profile',
      manufacturerId: 'siemens',
      displayName: 'Siemens S7 Modbus Profile Adapter',
      version: '1.2.0',
      deploymentTier: 'downloadable_integration_package' as const,
      targetProtocolIds: ['serial_modbus_rtu', 'mqtt_v311'],
      requiredPermissions: ['serial:read', 'network:lan_poll'],
      minSoscVersion: '1.0.0',
      artifactUrl: 'https://registry.sosc.example/packages/siemens-modbus-1.2.0.json',
      sha256Digest: 'a'.repeat(64),
      signerId: 'sosc.release.signing-key-01',
      signerPublicKeyPem: pubPem,
    };
    const validSig = signIntegrationPackageManifest(baseManifest, privPem);

    const accepted = await platform.ecosystemRegistry.verifyAndRegisterPackage(
      { ...baseManifest, signatureBase64: validSig },
      { approveImmediately: true, operatorId: 'operator.admin' }
    );
    assert.equal(accepted.accepted, true);
    assert.equal(accepted.record.approvalStatus, 'verified_approved');

    // Tampered version MUST be rejected fail-closed
    const tampered = await platform.ecosystemRegistry.verifyAndRegisterPackage({
      ...baseManifest,
      version: '1.2.1',
      signatureBase64: validSig,
    });
    assert.equal(tampered.accepted, false);
    assert.equal(tampered.record.approvalStatus, 'rejected_untrusted');
  } finally {
    await platform.close();
  }
});
