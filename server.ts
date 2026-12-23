import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import { FileSystemStorageAdapter, SoSCPlatform } from './src/core/index.js';
import { createApiRouter } from './src/server/api.js';
import viteConfigExport from './vite.config.js';

const rawPort = Number(process.env.SOSC_PORT ?? (process.env.NODE_ENV === 'production' ? process.env.PORT : undefined) ?? 3000);
const PORT = Number.isFinite(rawPort) && rawPort > 0 && rawPort !== 8080 ? rawPort : 3000;
const DATA_DIR = path.resolve(process.cwd(), '.sosc-data');

export async function createAppServer() {
  const storage = new FileSystemStorageAdapter(DATA_DIR);
  const platform = new SoSCPlatform({ storage });
  await platform.initialize();

  const app = express();
  app.disable('x-powered-by');
  app.use((_req, res, next) => {
    res.setHeader(
      'Permissions-Policy',
      'bluetooth=(self), usb=(self), serial=(self), hid=(self), camera=(self), microphone=(self), geolocation=(self)'
    );
    next();
  });
  app.use(express.json({ limit: '5mb' }));

  const { router, sessionGuard } = createApiRouter(platform);
  await sessionGuard.hydrate();
  app.use('/api/v1', router);

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      specification: 'UIF v1.0',
      storage: storage.driver,
      authMode: sessionGuard.getAuthMode(),
    });
  });

  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(path.resolve(process.cwd(), 'dist', 'index.html'));
  if (isProd) {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const resolvedViteConfig =
      typeof viteConfigExport === 'function'
        ? await viteConfigExport({ command: 'serve', mode: process.env.NODE_ENV || 'development' })
        : await viteConfigExport;
    const uidSuffix = typeof process.getuid === 'function' ? String(process.getuid()) : 'user';
    const vite = await createViteServer({
      ...resolvedViteConfig,
      configFile: false,
      cacheDir: path.join(os.tmpdir(), `sosc-vite-cache-${uidSuffix}`),
      server: {
        ...(resolvedViteConfig?.server ?? {}),
        middlewareMode: true,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  return { app, platform, sessionGuard };
}

const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith('server.ts') || process.argv[1].endsWith('server.js'));

if (isDirectRun) {
  createAppServer()
    .then(({ app, platform }) => {
      const server = app.listen(PORT, '0.0.0.0', () => {
        console.log(`[SoSC UIF v1.0] Server listening on http://0.0.0.0:${PORT}`);
      });
      const shutdown = async () => {
        server.close();
        await platform.close();
        process.exit(0);
      };
      process.on('SIGINT', () => void shutdown());
      process.on('SIGTERM', () => void shutdown());
    })
    .catch((err) => {
      console.error('[SoSC UIF v1.0] Failed to start server:', err);
      process.exit(1);
    });
}
