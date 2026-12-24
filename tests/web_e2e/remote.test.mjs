// Remote access on 127.0.0.1: a token, TLS with a throwaway certificate, login and every way back to it.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { get } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { epochOf, launch, openPage, play, ready, shot, startServer, until } from './helpers.mjs';

const TOKEN = 'e2e-token-0123456789abcdef';

describe('remote access', { timeout: 60000 }, () => {
  let server, browser, context, page, problems, tmp, args;

  before(async () => {
    tmp = mkdtempSync(join(tmpdir(), 'talos-e2e-tls-'));
    const cert = join(tmp, 'cert.pem'), key = join(tmp, 'key.pem'), token = join(tmp, 'token');
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '1',
      '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'], { stdio: 'ignore', timeout: 20000 });
    writeFileSync(token, `${TOKEN}\n`, { mode: 0o600 });
    args = ['--allow-remote', '--token-file', token, '--tls-cert', cert, '--tls-key', key];
    server = await startServer(args, { scheme: 'https' });
    browser = await launch();
    ({ context, page, problems } = await openPage(browser, server.url, { viewport: { width: 1440, height: 900 }, ignoreHTTPSErrors: true }));
  });
  after(async () => {
    await browser?.close();
    await server?.stop();
    if (tmp) rmSync(tmp, { recursive: true, force: true });
  });

  const status = (path) => new Promise((resolve, reject) => {
    get(`${server.url}${path}`, { rejectUnauthorized: false, agent: false, timeout: 3000 }, (res) => {
      resolve(res.statusCode);
      res.destroy();
    }).on('error', reject);
  });
  const atLogin = (p = page) => until(() => new URL(p.url()).pathname === '/login', { timeout: 15000, what: 'the login page' });
  async function signIn(token = TOKEN, p = page) {
    await p.fill('#token', token);
    await p.click('button:has-text("Sign in")');
  }

  it('asks for the token before showing anything', async () => {
    await atLogin();
    for (const path of ['/api/snapshot', '/api/stream', '/api/scenarios', '/js/main.js', '/metrics']) {
      assert.equal(await status(path), 401, path);
    }
    await shot(page, 'login');
  });

  it('refuses a wrong token in words', async () => {
    await signIn('wrong-token-0123456789');
    await until(async () => (await page.locator('#login-error').innerText()) === 'That token is not right.', { what: 'the error' });
    await shot(page, 'login-wrong');
    assert.equal((await context.cookies()).length, 0);
  });

  it('signs in: the page works, the cookie is locked down, the token stays out of sight', async () => {
    await signIn();
    await ready(page);
    const [cookie, ...rest] = await context.cookies();
    assert.equal(rest.length, 0);
    assert.deepEqual([cookie.httpOnly, cookie.secure, cookie.sameSite], [true, true, 'Strict']);
    assert.notEqual(cookie.value, TOKEN);
    assert.ok(!page.url().includes(TOKEN));
    await until(() => page.locator('#pb-entry option').count(), { what: 'the catalogue' });
    await play(page, 'botnet', {});
    const epoch = await epochOf(page);
    await page.click('#reset-all');
    await until(async () => (await epochOf(page)) !== epoch, { what: 'reset over TLS' });
  });

  it('signing out in another tab sends the open view to the login page', async () => {
    const other = await context.newPage();
    await other.goto(`${server.url}/login`);
    await other.click('button:has-text("Sign out")');
    await atLogin(other);
    await atLogin();
    await other.close();
  });

  it('a session the browser no longer has leads to the login page at the next action', async () => {
    await signIn();
    await ready(page);
    await context.clearCookies();
    await page.click('#reset-all');
    await atLogin();
  });

  it('a session the server no longer knows (restart) leads to the login page by itself', async () => {
    await signIn();
    await ready(page);
    const { port } = server;
    await server.stop();
    server = await startServer(args, { port, scheme: 'https' });
    await atLogin();
  });

  it('never wrote the token or a cookie to its log, and the page ran cleanly', () => {
    assert.ok(!server.log().includes(TOKEN));
    assert.doesNotMatch(server.log(), /talos_session=/);
    assert.deepEqual(problems.page, []);
    assert.deepEqual(problems.csp, []);
    assert.deepEqual(problems.external, []);
  });
});
