import { createApp } from "./app.js";
import { loadConfig } from "./config.js";
import { openDatabase } from "./db.js";
import { ConsoleMailer } from "./mailer.js";

const config = loadConfig();
const db = openDatabase(config.databasePath);
const app = createApp({ config, db, mailer: new ConsoleMailer() });

const server = app.listen(config.port, () => {
  console.log(`acme-auth-service listening on http://localhost:${config.port}`);
});

function shutdown(signal: string): void {
  console.log(`${signal} received, shutting down`);
  server.close(() => {
    db.close();
    process.exit(0);
  });
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
