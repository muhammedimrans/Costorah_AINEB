// Entry point: node --import tsx server/main.ts   (configuration: see README.md)
import { configFromEnv, createConsole } from './console.ts';

const listen = process.env.CONSOLE_LISTEN || '0.0.0.0:8080';
const i = listen.lastIndexOf(':');
const [host, port] = [listen.slice(0, i), Number(listen.slice(i + 1))];
let cfg;
try {
  cfg = configFromEnv();
} catch (e: any) {
  console.error(`aineb-console: refusing to start: ${e.message}`);
  process.exit(1);
}
createConsole(cfg).listen(port, host, () => {
  console.log(`aineb-console on http://${listen} for ${cfg.gateways.length} gateway(s)${cfg.idsvc ? ', identity service' : ''}${cfg.ra.length ? ', revocation authority' : ''}`);
});
