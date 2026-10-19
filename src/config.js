import path from 'node:path';
import { fileURLToPath } from 'node:url';

const env = process.env;
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dataDir = path.resolve(env.PANEL_DATA_DIR || path.join(root, 'data'));

export const config = {
  root,
  host: env.PANEL_HOST || '127.0.0.1',
  port: Number(env.PANEL_PORT || 8443),
  // TLS is terminated here when both are set; otherwise run behind a TLS proxy.
  tlsKey: env.PANEL_TLS_KEY || '',
  tlsCert: env.PANEL_TLS_CERT || '',
  // Only trust X-Forwarded-* when a reverse proxy we control sits in front.
  trustProxy: env.PANEL_TRUST_PROXY === '1',
  // Optional canonical origin, e.g. https://panel.example.com. Used for the CSRF origin check.
  origin: env.PANEL_ORIGIN || '',
  dataDir,
  dbFile: path.join(dataDir, 'panel.db'),
  keyFile: path.join(dataDir, 'secret.key'),
  vhostsRoot: path.resolve(env.PANEL_VHOSTS_ROOT || path.join(dataDir, 'vhosts')),
  generatedDir: path.resolve(env.PANEL_GENERATED_DIR || path.join(dataDir, 'generated')),
  serverIp: env.PANEL_SERVER_IP || '203.0.113.10',
  session: {
    idleMs: 30 * 60 * 1000,
    absoluteMs: 12 * 60 * 60 * 1000,
    mfaPendingMs: 5 * 60 * 1000,
  },
  login: {
    perIpPer15Min: Number(env.PANEL_LOGIN_IP_LIMIT || 20),
    maxFailures: 5,
    lockMs: 15 * 60 * 1000,
  },
  maxBodyBytes: 2 * 1024 * 1024,
  maxEditableFileBytes: 1024 * 1024,
  phpVersions: ['8.1', '8.2', '8.3', '8.4'],
};
