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
        FSMP_POW_BITS: '14',
        FSMP_STAMP_BITS: '12',
        FSMP_TRUST_PROXY: '1',
        FSMP_SELF_URL: 'https://fsmp.narrasite.com',
        FSMP_DATA_DIR: '/var/lib/fsmp-relay',
      },
    },
  ],
};
