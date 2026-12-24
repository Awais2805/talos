// Accessibility regressions (WCAG 2.2 AA) found by audit: focus, shortcuts, announcements, layout, forced colours.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { launch, logDir, openPage, ready, sleep, startServer, until } from './helpers.mjs';

const TOKEN = 'a11y-test-token-0123456789';
const onBody = (page) => page.evaluate(() => !document.activeElement || document.activeElement === document.body);
const spoken = (page) => page.evaluate(() => [...document.querySelectorAll('[aria-live],[role=status],[role=alert]')]
  .map((e) => e.textContent).join(' | '));

describe('accessibility', { timeout: 120000 }, () => {
  let server, remote, browser, page;
  const dir = logDir({ name: 'A11y sensor' });
  const traffic = (n) => {
    for (let i = 0; i < n; i++) {
      const c = dir.conn();
      dir.writeConn(c);
      dir.writeEve(dir.alertFor(c, `A11y ${i}`));
    }
  };
  const clearSelection = () => page.evaluate(() => window.__talos.store.select(null));

  before(async () => {
    dir.start();
    traffic(3);
    server = await startServer(['--logs', dir.dir]);
    process.env.TALOS_WEB_TOKEN = TOKEN;
    try {
      remote = await startServer(['--allow-remote', '--scenario', 'office']);
    } finally {
      delete process.env.TALOS_WEB_TOKEN;
    }
    browser = await launch();
    ({ page } = await openPage(browser, server.url));
    await ready(page);
    await until(() => page.locator('#alert-list button').count().then((n) => n === 3), { what: '3 alerts' });
  });
  after(async () => {
    dir.stopBeating();
    await browser?.close();
    await server?.stop();
    await remote?.stop();
  });

  it('2.4.3 keeps focus after "Source host" and "Clear" in Details', async () => {
    for (const name of ['Source host', 'Clear']) {
      await page.locator('#flow-rows button').first().focus();
      await page.keyboard.press('Enter');
      const button = page.locator('#inspector-body button', { hasText: name });
      await button.focus();
      await page.keyboard.press('Enter');
      await sleep(300);
      assert.equal(await onBody(page), false, `focus fell to <body> after "${name}"`);
      await clearSelection();
      await sleep(200);
    }
  });

  it('2.1.4 single-letter shortcuts do nothing while a button has focus', async () => {
    await page.locator('#pause').focus();
    await page.keyboard.press('/');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'pause');
  });

  it('4.1.3 says when a search matches no flow', async () => {
    await page.fill('#f-text', 'zzzz-nothing');
    await sleep(1500);
    const said = await spoken(page);
    await page.fill('#f-text', '');
    assert.match(said, /no flow|\b0 (of|flows|match)/i);
  });

  it('1.4.1 keeps the legend tones apart in forced colours', async () => {
    await page.emulateMedia({ forcedColors: 'active' });
    const colours = await page.$$eval('.legend i', (all) => all.map((i) => getComputedStyle(i).color));
    await page.emulateMedia({ forcedColors: 'none' });
    assert.equal(new Set(colours).size, colours.length, colours.join(' '));
  });

  it('lays the legend out in lines, not a narrow column, on a portrait tablet', async () => {
    await page.setViewportSize({ width: 768, height: 1024 });
    await sleep(500);
    const box = await page.locator('.legend').boundingBox();
    await page.setViewportSize({ width: 1280, height: 720 });
    assert.ok(box.height <= 110 && box.width >= 180, `legend is ${Math.round(box.width)}x${Math.round(box.height)}`);
  });

  it('shows the details when a flow is tapped on a phone', async () => {
    const phone = await openPage(browser, server.url, { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true });
    try {
      await ready(phone.page);
      // live mode opens on the Flows tab (tapping it again would close it)
      await phone.page.locator('#flow-rows tr').first().tap({ timeout: 5000 });
      await sleep(400);
      assert.ok(await phone.page.locator('#inspector-body h3').isVisible(), 'the tap changed nothing the user can read');
    } finally {
      await phone.context.close();
    }
  });

  it('offers Sign out after a token sign-in on a loopback address', async () => {
    const o = await openPage(browser, remote.url);
    try {
      await o.page.fill('#token', TOKEN);
      await o.page.press('#token', 'Enter');
      await ready(o.page);
      assert.ok(await o.page.locator('#signout').isVisible());
    } finally {
      await o.context.close();
    }
  });

  it('2.4.3 keeps focus when the focused alert ages out of the list', async () => {
    await clearSelection();
    await page.locator('#alert-list button').last().focus();
    traffic(105);
    await until(() => page.locator('#alert-list button').count().then((n) => n === 100), { what: 'a full alert list' });
    await sleep(500);
    assert.equal(await onBody(page), false, 'focus fell to <body>');
  });

  it('4.1.3 announces that a sensor has gone stale', async () => {
    dir.stopBeating();
    await until(() => page.evaluate(() => [...window.__talos.store.state.sensors.values()][0].state === 'stale'),
      { timeout: 16000, what: 'a stale sensor' });
    await until(async () => /stale|heartbeat|stopped/i.test(await spoken(page)), { timeout: 4000, what: 'an announcement' });
  });
});
