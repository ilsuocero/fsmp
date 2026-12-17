const path = require('node:path');

module.exports = {
  apps: [
    {
      name: 'fsmp-relay',
      script: 'src/index.js',
      interpreter: process.env.FSMP_NODE_BIN || 'node',
      node_args: '--no-warnings',
      cwd: path.resolve(__dirname, '..'),
      env: {
        NODE_ENV: 'production',
        HOST: '127.0.0.1',
        PORT: '7700',
        FSMP_POW_BITS: '14',
        FSMP_STAMP_BITS: '14',
        FSMP_TRUST_PROXY: '1',
        FSMP_SELF_URL: process.env.FSMP_SELF_URL || 'https://fsmp.acme.example',
        FSMP_DATA_DIR: path.resolve(__dirname, '../data'),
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
