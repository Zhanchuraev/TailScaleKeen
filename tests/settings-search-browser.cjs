// Search is local. No request should contain a search term or change router settings.
const {before, after, test} = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {chromium} = require('playwright');

const web = path.resolve(__dirname, '../web');
const origin = 'http://search.test';
const results = '#settings-search-results button[data-page]';
let browser;
before(async () => { browser = await chromium.launch({channel: process.env.TSK_CHROMIUM_CHANNEL}); });
after(async () => { await browser?.close(); });

async function fixture(t, {lang='ru', width=1280, signedIn=true, start='overview'} = {}) {
    const page = await browser.newPage({viewport: {width, height: 720}, colorScheme: width === 320 ? 'dark' : 'light'});
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    t.after(async () => {
        await page.context().close();
        assert.deepEqual(errors, []);
    });
    await page.route('**/*', route => {
        const req = route.request(), url = new URL(req.url());
        if (url.origin !== origin || req.method() !== 'GET' || url.href.includes('private-search')) {
            errors.push(req.method() + ' ' + url.href);
            return route.abort();
        }
        const send = json => route.fulfill({json});
        if (url.pathname === '/') return route.fulfill({path:path.join(web, 'index.html')});
        if (url.pathname.startsWith('/static/')) return route.fulfill({path:path.join(web, url.pathname.slice(8))});
        switch (url.pathname) {
            case '/api/session': return send({configured:true, authenticated:signedIn, version:'1.14.3', user:'fixture', csrf:'fixture'});
            case '/api/dashboard': return send({
                panel_version:'1.14.3', config:{auth_source:'Local', port:8092}, system:{},
                tailscale:{backend_state:'Running', online:true, version:'1.106.6', health:[], prefs:{},
                    self:{ID:'self', HostName:'Router'}, peers:[]},
                devices:{}, jobs:[],
            });
            case '/api/update-notices': return send({client:{status:'ok'}, panel:{status:'ok'}});
            case '/api/panel-update-status': return send({});
            case '/api/panel-settings': return send({port:8092, username:'fixture'});
            case '/api/router-clients':
            case '/api/wake': return send([]);
            case '/api/egress': return send({choices:[], current:{target:'system', label:'System'}});
            default: errors.push(url.pathname); return route.fulfill({status:404, json:{}});
        }
    });
    await page.goto(origin + '/?lang=' + lang + '#' + start);
    await page.locator(signedIn ? '#main h1' : '#login-form').waitFor();
    return {
        page, open:page.locator('#settings-search-open'), dialog:page.locator('dialog#settings-search'),
        input:page.locator('#settings-search-input'), items:page.locator(results),
    };
}

for (const [width, lang] of [[320, 'ru'], [390, 'en'], [1440, 'ru']]) {
    test('search fits the header and opens settings directly, ' + lang + ' at ' + width, async t => {
        const {page, open, dialog, input, items} = await fixture(t, {width, lang});
        await page.evaluate(() => document.fonts.ready);
        assert.equal(await page.locator('.sidebar-bottom').count(), 0);
        assert.equal(await page.locator('#live-state').isVisible(), false);
        const button = await open.boundingBox(), gear = await page.locator('#theme').boundingBox();
        assert.ok(button.x >= 0 && button.x + button.width <= gear.x && gear.x + gear.width <= width);
        assert.match(await open.getAttribute('aria-label'), lang === 'ru' ? /поиск/i : /search/i);
        await open.click();
        await dialog.waitFor();
        assert.ok(await input.evaluate(el => el === document.activeElement));
        assert.ok(await items.count() > 0, 'empty input offers popular destinations');
        assert.ok(await dialog.evaluate(el => el.scrollWidth <= el.clientWidth + 1 &&
            el.getBoundingClientRect().left >= 0 && el.getBoundingClientRect().right <= innerWidth + 1));
        await input.fill('  dNs  ');
        assert.equal(await items.first().getAttribute('data-page'), 'routes');
        await page.keyboard.press('Enter');
        await dialog.waitFor({state:'hidden'});
        await page.locator('#dns-form').waitFor();
        assert.equal(new URL(page.url()).hash, '#routes');
        assert.ok(await page.locator('#dns-form').evaluate(node => node === document.activeElement));
        for (const [term, target, selector] of [
            [lang === 'ru' ? 'выходной узел' : 'exit node', 'exit', '#exit-chooser'],
            ['Wake-on-LAN', 'peers', '#router-clients-tab'],
            [lang === 'ru' ? 'пароль' : 'password', 'system', '#account-form'],
        ]) {
            await open.click();
            await input.fill(term);
            assert.equal(await items.first().getAttribute('data-page'), target, term);
            await items.first().click();
            await dialog.waitFor({state:'hidden'});
            await page.locator(selector).waitFor();
            assert.ok(await page.locator(selector).evaluate(node => node === document.activeElement), term);
            assert.equal(new URL(page.url()).hash, '#' + target);
            if (selector === '#router-clients-tab') {
                assert.equal(await page.getAttribute(selector, 'aria-pressed'), 'true');
                await page.locator('#router-client-list[aria-busy=false]').waitFor();
                assert.equal(await page.locator('dialog[open]').count(), 0);
            }
        }
    });
}

test('keyboard search respects text fields, supports arrow selection and handles no matches', async t => {
    const {page, open, dialog, input, items} = await fixture(t, {start:'peers'});
    const peers = page.locator('#peer-search');
    await peers.fill('local filter');
    await page.keyboard.press('Control+k');
    assert.equal(await dialog.isVisible(), false);
    await open.focus();
    await page.keyboard.press('Control+k');
    await dialog.waitFor();
    await input.fill('private-search <img src=x>');
    assert.equal(await items.count(), 0);
    assert.equal(await dialog.locator('img').count(), 0);
    const status = page.locator('#settings-search-status');
    await status.waitFor();
    assert.ok((await status.innerText()).trim().length);
    await page.keyboard.press('Enter');
    assert.ok(await dialog.isVisible());
    await page.keyboard.press('Escape');
    await dialog.waitFor({state:'hidden'});
    assert.ok(await open.evaluate(el => document.activeElement === el));
    assert.equal(await peers.inputValue(), 'local filter');
    await page.keyboard.press('Meta+k');
    await dialog.waitFor();
    assert.equal(await input.inputValue(), '');
    await page.locator('#settings-search-close').click();
    await dialog.waitFor({state:'hidden'});
    await open.click();
    assert.ok(await items.count() >= 2);
    const second = await items.nth(1).getAttribute('data-page');
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('ArrowUp');
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('Enter');
    await dialog.waitFor({state:'hidden'});
    await page.locator('#main.page-' + second).waitFor();
    assert.equal(new URL(page.url()).hash, '#' + second);
});

test('a same-page search and a cancelled navigation both preserve a route draft', async t => {
    const {page, open, input, items} = await fixture(t, {start:'routes'});
    const field = page.locator('#routes-form [name=routes]');
    await field.fill('192.0.2.0/24');
    let prompts = 0;
    page.on('dialog', dialog => { prompts++; return dialog.dismiss(); });
    await open.click();
    await input.fill('dns');
    await items.first().click();
    assert.equal(await field.inputValue(), '192.0.2.0/24');
    assert.equal(prompts, 0);
    await open.click();
    await input.fill('пароль');
    await items.first().click();
    await page.waitForFunction(() => location.hash === '#routes');
    assert.equal(prompts, 1);
    assert.equal(await field.inputValue(), '192.0.2.0/24');
});

test('the shortcut does not expose settings on the sign-in screen', async t => {
    const {page, open, dialog} = await fixture(t, {signedIn:false});
    assert.equal(await open.isVisible(), false);
    await page.locator('#login-form button[type=submit]').focus();
    await page.keyboard.press('Control+k');
    assert.equal(await dialog.isVisible(), false);
    await page.keyboard.press('Meta+k');
    assert.equal(await dialog.isVisible(), false);
});
