const path = require('node:path');

module.exports = {
  apps: [
    {
      name: 'fsmp-relay',
      script: 'src/index.js',
      interpreter: process.env.FSMP_NODE_BIN || process.execPath,
      node_args: '--no-warnings',
      cwd: path.resolve(__dirname, '..'),
      env: {
        NODE_ENV: 'production',
        HOST: process.env.HOST || '127.0.0.1',
        PORT: process.env.PORT || '7700',
        FSMP_POW_BITS: process.env.FSMP_POW_BITS || '14',
        FSMP_STAMP_BITS: process.env.FSMP_STAMP_BITS || '14',
        FSMP_TRUST_PROXY: process.env.FSMP_TRUST_PROXY || '1',
        // Set to this node's exact canonical public HTTPS URL (e.g. 'https://relay1.example.org').
        FSMP_SELF_URL: process.env.FSMP_SELF_URL || '',
        // Comma-separated peer relay HTTPS URLs (leave empty on LAN-only nodes; public HTTPS nodes auto-bootstrap).
        FSMP_PEERS: process.env.FSMP_PEERS || '',
        // Macro-region/continent for Small-World peer topology: eu | na | sa | ap | af | oc
        FSMP_REGION: process.env.FSMP_REGION || 'eu',
        // Set '0' on private LAN-only relays so they do not dial public internet bootstrap seeds.
        FSMP_ENABLE_BOOTSTRAP: process.env.FSMP_ENABLE_BOOTSTRAP || '1',
        // MUST stay '0' on public internet relays (SSRF protection).
        FSMP_ALLOW_PRIVATE_PEERS: process.env.FSMP_ALLOW_PRIVATE_PEERS || '0',
        // Forces the one-time /setup wizard (or npm run setup) until completed.
        FSMP_REQUIRE_SETUP: process.env.FSMP_REQUIRE_SETUP || '1',
        // Recommended: generate once with `openssl rand -hex 32`.
        FSMP_IP_HMAC_SECRET: process.env.FSMP_IP_HMAC_SECRET || '',
        FSMP_DATA_DIR: process.env.FSMP_DATA_DIR || path.resolve(__dirname, '../data'),
        FSMP_MAX_BLOBS: '65536',
        FSMP_MAX_FRAMES_PER_MAILBOX: '10000',
        FSMP_MAX_TOTAL_FRAMES: '50000',
        FSMP_RATE_LIMIT_10S: '200',
        FSMP_WRITE_RATE_LIMIT_10S: '50',
        FSMP_MAX_STREAMS_PER_IP: '24',
      },
    },
  ],
};
