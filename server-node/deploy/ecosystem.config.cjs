module.exports = {
  apps: [
    {
      name: 'fsmp-relay',
      script: 'src/index.js',
      cwd: __dirname + '/..',
      env: {
        NODE_ENV: 'production',
        HOST: '127.0.0.1',
        PORT: '7700',
        FSMP_POW_BITS: '16',
        FSMP_STAMP_BITS: '14',
        FSMP_DATA_DIR: '/var/lib/fsmp-relay',
      },
    },
  ],
};
