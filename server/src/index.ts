import "dotenv/config";
import { createProxyServer, loadConfigFromEnv } from "./server.js";

const config = loadConfigFromEnv();
const server = createProxyServer(config);

server.listen(config.port, config.host, () => {
  console.log(
    `[pq-vault-server] Listening on http://${config.host}:${config.port} (network=${config.network}, blockfrostProxy=${Boolean(config.blockfrostApiKey)}, privateRelays=${config.privateRelayEndpoints.length}, static=${config.serveStatic})`
  );
});
