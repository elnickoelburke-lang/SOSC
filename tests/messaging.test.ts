import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  CommunicationBus,
  HttpBusTransport,
  InProcessBusTransport,
  inspectOsiStack,
  MemoryStorageAdapter,
  TcpSocketTransport,
  TransportProtocol,
  UdpDatagramTransport,
  WebSocketBusTransport,
} from '../src/core/index.js';

describe('Domain 4: Universal Communication, Messaging & 7-Layer OSI Transports', () => {
  it('separates control-plane and data-plane exchanges and reports verified delivery receipts', async () => {
    const bus = new CommunicationBus(new MemoryStorageAdapter());
    bus.registerTransport(new InProcessBusTransport());

    const seenPlanes: string[] = [];
    await bus.registerEndpoint('sys.target', async (msg) => {
      seenPlanes.push(msg.plane);
      return { receivedMessageId: msg.messageId, plane: msg.plane };
    });

    const ctl = await bus.sendControlMessage({
      sourceSystemId: 'sys.source',
      targetSystemId: 'sys.target',
      messageType: 'capability_exchange',
      payload: { capabilities: ['cap.a'] },
    });
    assert.equal(ctl.receipt.status, 'acknowledged');
    assert.equal(ctl.message.plane, 'control');
    assert.equal(ctl.receipt.osiLayer, 7);
    assert.ok((ctl.receipt.wireBytes ?? 0) > 0);

    const dat = await bus.sendDataMessage({
      sourceSystemId: 'sys.source',
      targetSystemId: 'sys.target',
      payloadType: 'file_transfer',
      contentType: 'application/json',
      payload: { fileName: 'sample.json', data: 'abc' },
    });
    assert.equal(dat.receipt.status, 'acknowledged');
    assert.equal(dat.message.plane, 'data');
    assert.deepEqual(seenPlanes, ['control', 'data']);
    await bus.close();
  });

  it('delivers genuine wire-framed messages across TCP (L4), UDP (L4), HTTP/REST (L7), and RFC 6455 WebSocket (L7) with Layer 6 Gzip', async () => {
    const bus = new CommunicationBus(new MemoryStorageAdapter());
    const tcp = new TcpSocketTransport();
    const udp = new UdpDatagramTransport();
    const http = new HttpBusTransport('http');
    const rest = new HttpBusTransport('rest');
    const ws = new WebSocketBusTransport();

    bus.registerTransport(new InProcessBusTransport());
    bus.registerTransport(tcp);
    bus.registerTransport(udp);
    bus.registerTransport(http);
    bus.registerTransport(rest);
    bus.registerTransport(ws);

    try {
      await bus.registerEndpoint('sys.osi.target', async (msg) => ({
        echoed: true,
        transport: msg.transport,
        encoding: msg.presentationEncoding,
        payloadKey: msg.payload.probe,
      }));

      const transportsToTest: Array<{ protocol: TransportProtocol; expectedLayer: 4 | 7; encoding: 'json' | 'gzip+json' }> = [
        { protocol: 'tcp', expectedLayer: 4, encoding: 'json' },
        { protocol: 'tcp', expectedLayer: 4, encoding: 'gzip+json' },
        { protocol: 'udp', expectedLayer: 4, encoding: 'gzip+json' },
        { protocol: 'http', expectedLayer: 7, encoding: 'json' },
        { protocol: 'rest', expectedLayer: 7, encoding: 'gzip+json' },
        { protocol: 'websocket', expectedLayer: 7, encoding: 'gzip+json' },
      ];

      for (const spec of transportsToTest) {
        const res = await bus.sendControlMessage({
          sourceSystemId: 'sys.osi.source',
          targetSystemId: 'sys.osi.target',
          messageType: 'capability_exchange',
          transport: spec.protocol,
          presentationEncoding: spec.encoding,
          payload: { probe: `osi-${spec.protocol}-${spec.encoding}` },
        });
        assert.equal(res.receipt.status, 'acknowledged', `Expected ack for ${spec.protocol}`);
        assert.equal(res.receipt.transport, spec.protocol);
        assert.equal(res.receipt.osiLayer, spec.expectedLayer);
        assert.equal(res.receipt.presentationEncoding, spec.encoding);
        assert.ok((res.receipt.wireBytes ?? 0) > 0);
        assert.equal(res.receipt.responsePayload?.echoed, true);
        assert.equal(res.receipt.responsePayload?.payloadKey, `osi-${spec.protocol}-${spec.encoding}`);
      }

      const catalog = bus.getLiveTransportCatalog();
      assert.equal(catalog.find((c) => c.protocol === 'tcp')?.status, 'active_bus_transport');
      assert.equal(catalog.find((c) => c.protocol === 'udp')?.status, 'active_bus_transport');
      assert.equal(catalog.find((c) => c.protocol === 'websocket')?.status, 'active_bus_transport');
      assert.equal(catalog.find((c) => c.protocol === 'grpc')?.status, 'interface_ready');

      const layers = inspectOsiStack({
        registeredTransports: catalog,
        activeSessionsCount: 1,
        dedupKeysCount: bus.getDedupKeyCount(),
        tcpBindingsCount: tcp.getBindings().length,
        udpBindingsCount: udp.getBindings().length,
        httpPort: http.getPort(),
        wsPort: ws.getPort(),
      });
      assert.equal(layers.length, 7);
      assert.deepEqual(
        layers.map((l) => l.layer),
        [1, 2, 3, 4, 5, 6, 7]
      );
      assert.ok(tcp.getBindings().length >= 1);
      assert.ok(udp.getBindings().length >= 1);
      assert.ok(typeof http.getPort() === 'number');
      assert.ok(typeof ws.getPort() === 'number');
    } finally {
      await bus.close();
    }
  });

  it('detects duplicate messages via idempotencyKey and handles timeouts/retries safely', async () => {
    const bus = new CommunicationBus(new MemoryStorageAdapter());
    bus.registerTransport(new InProcessBusTransport());

    let invokeCount = 0;
    await bus.registerEndpoint('sys.dedup', async () => {
      invokeCount += 1;
      return { ok: true };
    });

    const first = await bus.sendControlMessage({
      sourceSystemId: 'sys.a',
      targetSystemId: 'sys.dedup',
      messageType: 'coordination_message',
      idempotencyKey: 'idem-001',
      payload: {},
    });
    const second = await bus.sendControlMessage({
      sourceSystemId: 'sys.a',
      targetSystemId: 'sys.dedup',
      messageType: 'coordination_message',
      idempotencyKey: 'idem-001',
      payload: {},
    });
    assert.equal(first.receipt.status, 'acknowledged');
    assert.equal(second.receipt.status, 'duplicate_ignored');
    assert.equal(invokeCount, 1);

    // Timeout handling
    await bus.registerEndpoint('sys.slow', async () => {
      await new Promise((r) => setTimeout(r, 120));
      return { late: true };
    });
    const timedOut = await bus.sendControlMessage({
      sourceSystemId: 'sys.a',
      targetSystemId: 'sys.slow',
      messageType: 'operational_instruction',
      timeoutMs: 25,
      maxRetries: 0,
      payload: {},
    });
    assert.equal(timedOut.receipt.status, 'timed_out');
    assert.equal(timedOut.receipt.error?.code, 'DELIVERY_TIMEOUT');
    await bus.close();
  });
});
