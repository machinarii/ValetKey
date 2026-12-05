// node docs/images/phone-flow.js PAGES_DIR OUT_DIR light|dark
// Plays the pages from pages.py inside phone.html and writes numbered PNG frames and frames.txt
// (ffmpeg's concat list, with how long each frame stays). Needs playwright-core; CHROME names the browser.
const { chromium } = require('playwright-core');
const fs = require('fs');
(async () => {
  const [dir, out, scheme] = process.argv.slice(2).map((a, i) => i < 2 ? require('path').resolve(a) : a);
  fs.mkdirSync(out, { recursive: true });
  const browser = await chromium.launch({ executablePath: process.env.CHROME });
  const page = await browser.newPage({ viewport: { width: 460, height: 960 }, deviceScaleFactor: 1.5, colorScheme: scheme });
  await page.goto(`file://${__dirname}/phone.html`);
  const list = []; let n = 0, view;
  const shot = async ms => { const f = `${out}/f${String(n++).padStart(4, '0')}.png`; await page.screenshot({ path: f }); list.push(`file '${f}'\nduration ${ms / 1000}`); };
  const set = (sel, style) => page.evaluate(([s, st]) => Object.assign(document.querySelector(s).style, st), [sel, style]);
  const caption = (i, text) => page.evaluate(([i, t]) => { document.querySelector('#cap').innerHTML = `<b>${i}</b>${t}`; }, [i, text]);
  const go = async file => {
    if (view) { await set('#prog', { width: '35%' }); await shot(160); }
    await page.evaluate(f => { document.querySelector('#view').src = f; }, `file://${dir}/${file}`);
    view = page.frames().find(f => f.url().endsWith(file)) || await page.waitForEvent('framenavigated', f => f.url().endsWith(file));
    await view.waitForLoadState('load');
    // the stage stands in for the broker: a submit shows its busy state and goes nowhere
    await view.evaluate(() => document.addEventListener('submit', e => e.preventDefault()));
    const top = await view.evaluate(() => getComputedStyle(document.querySelector('.top')).backgroundColor);
    await set('#status', { background: top });
    if (n) { await set('#prog', { width: '85%' }); await shot(140); }
    await set('#prog', { width: '0' });
  };
  const tap = async (loc, ms = 320) => {
    const b = await loc.boundingBox();
    await set('#tap', { display: 'block', left: b.x + b.width / 2 + 'px', top: b.y + b.height / 2 + 'px' });
    await shot(ms);
    await set('#tap', { display: 'none' });
    return b;
  };
  const scroll = async to => {
    const from = await view.evaluate(() => scrollY), steps = 9;
    to = Math.min(to, await view.evaluate(() => document.documentElement.scrollHeight - innerHeight));
    for (let i = 1; i <= steps; i++) {
      const k = i / steps, ease = k < .5 ? 2 * k * k : 1 - 2 * (1 - k) * (1 - k);
      await view.evaluate(y => scrollTo(0, y), from + (to - from) * ease); await shot(55);
    }
  };
  const busy = async () => { for (let i = 0; i < 4; i++) { await page.waitForTimeout(170); await shot(260); } };
  const code = async digits => {
    const boxes = view.locator('.code-boxes input');
    await tap(boxes.first()); await boxes.first().focus(); await shot(350);
    for (const [i, d] of [...digits].entries()) { await boxes.nth(i).pressSequentially(d); await shot(i < 5 ? 190 : 260); }
    await busy();
  };
  // the seal's drawing, frame by frame: the animations are held and moved by hand, so the frames do not depend on timing
  const seal = async hold => {
    for (const ms of [0, 110, 220, 330, 440, 550, 660, 2000]) {
      await view.evaluate(t => document.getAnimations().forEach(a => { a.pause(); a.currentTime = t; }), ms);
      await shot(ms < 2000 ? 110 : hold);
    }
  };

  await caption(1, 'Paste the key on the entry page');
  await go('1-entry.html'); await shot(2200);
  const value = view.locator('input[type=password]');
  await tap(value); await value.focus(); await shot(450);
  await value.fill('x'.repeat(28)); await shot(900);
  await scroll(9999); await shot(500);
  const store = view.locator('button.submit');
  await tap(store); await store.click(); await busy();

  await caption(2, 'The key is stored in the vault');
  await go('2-stored.html'); await seal(3200);

  await caption(3, 'Review the route an agent asks for');
  await go('3-approve.html'); await shot(2600);
  await scroll(9999); await shot(900);
  await caption(3, 'Set a time limit, enter your code');
  const lasts = view.locator('#lasts'), box = await tap(lasts);
  const options = await lasts.locator('option').allTextContents();
  await page.evaluate(([o, b]) => { const m = document.querySelector('#menu'); m.innerHTML = o.map((t, i) => `<div class="${i ? '' : 'on'}">${t}</div>`).join('');
    Object.assign(m.style, { display: 'block', left: b.x + 'px', top: b.y - 6 * 44 - 12 + 'px' }); }, [options, box]);
  await shot(1100);
  await tap(page.locator('#menu div', { hasText: '7 days' }));
  await lasts.selectOption({ label: '7 days' }); await set('#menu', { display: 'none' }); await shot(800);
  await code('482915');

  await caption(4, 'The agent can use the key, never see it');
  await go('4-active.html'); await seal(2800);

  await caption(5, 'A new version waits for your yes');
  await go('5-update.html'); await shot(2600);
  await scroll(9999); await shot(1200);
  await caption(5, 'Read the changes, enter your code');
  await code('730164');
  await caption(6, 'That machine installs it within the hour');
  await go('6-updated.html'); await seal(3600);
  fs.writeFileSync(`${out}/frames.txt`, list.join('\n') + '\n' + list[list.length - 1].split('\n')[0] + '\n');
  console.log(n, 'frames');
  await browser.close();
})();
