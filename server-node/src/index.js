import { createFsmpRelayServer } from './server.js';

const port = Number(process.env.PORT ?? 7700);
const host = process.env.HOST ?? '0.0.0.0';

const { server } = createFsmpRelayServer();

server.listen(port, host, () => {
  console.log(`[fsmp-server-node] Blind Seed + PoW Ledger + ZK-Relay listening on http://${host}:${port}`);
});
