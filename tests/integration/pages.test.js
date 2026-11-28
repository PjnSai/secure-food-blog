// Public pages: privacy notice, robots.txt, error page links.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { config } from "../../config.js";
import { db, startServer, resetDb, Client } from "./helpers.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(resetDb);
const client = () => new Client(server.base);

test("PG-01 the privacy notice is public and states the real retention periods", async () => {
  const res = await client().get("/privacy");
  assert.equal(res.status, 200);
  assert.match(res.text, new RegExp(`${config.limits.auditKeepDays} days`));
  assert.match(res.text, new RegExp(`${config.limits.auditKeepFlaggedDays} days`));
  assert.match(res.text, /\/privacy/, "linked from the footer");
});

test("PG-02 robots.txt asks every crawler to stay away while indexing is off", async () => {
  const res = await client().get("/robots.txt");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /^text\/plain/);
  assert.match(res.text, /^User-agent: \*\nDisallow: \/\n$/);
});

test("PG-03 the 404 page explains and offers ways onward", async () => {
  const res = await client().get("/no-such-page");
  assert.equal(res.status, 404);
  assert.match(res.text, /couldn(?:'|&#39;)t find that page/);
  assert.match(res.text, /href="\/browse"/);
  assert.match(res.text, /href="\/login"/, "signed-out visitors are offered sign-in");
});
