// Only local assets and a fake guest session. Neither clipboard path touches the host.
const {before, after, test} = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {chromium} = require('playwright');

const web = path.resolve(__dirname, '../web');
const project = 'https://github.com/Zhanchuraev/TailscaleKeen';
const command = 'tailscalekeen reset-password';
let browser;
before(async () => { browser = await chromium.launch({channel: process.env.TSK_CHROMIUM_CHANNEL}); });
after(async () => { await browser?.close(); });

async function fixture(t, {lang='ru', colorScheme='light', secure=false, configured=true}={}) {
    const origin = secure ? 'https://login.test' : 'http://login.test';
    const page = await browser.newPage({colorScheme});
    page.setDefaultTimeout(5000);
    const errors = [], requests = [];
    page.on('pageerror', e => errors.push(e.message));
    t.after(async () => {
        await page.context().close();
        assert.deepEqual(errors, []);
        assert.deepEqual(requests, ['GET /api/session']);
    });
    await page.route('**/*', route => {
        const req = route.request(), url = new URL(req.url());
        if (url.origin === origin && req.method() === 'GET') {
            if (url.pathname === '/') return route.fulfill({path:path.join(web, 'index.html')});
            if (url.pathname.startsWith('/static/')) return route.fulfill({path:path.join(web, url.pathname.slice(8))});
            if (url.pathname === '/api/session') {
                requests.push('GET /api/session');
                return route.fulfill({json:{configured, authenticated:false, version:'1.2.0', csrf:'fixture'}});
            }
        }
        requests.push(req.method() + ' ' + url.pathname);
        return route.abort();
    });
    await page.goto(origin + '/?lang=' + lang);
    await page.locator('#login-form').waitFor();
    await page.evaluate(() => {
        window.copies = [];
        Object.defineProperty(navigator, 'clipboard', {value:window.isSecureContext ? {
            writeText: async text => { window.copies.push(['clipboard', text]); },
        } : undefined});
        document.execCommand = action => {
            window.copies.push([action, window.getSelection().toString()]);
            return !window.denyCopy;
        };
        return document.fonts.ready;
    });
    return page;
}

async function checkWidths(page, selector) {
    for (const width of [320, 390, 1024, 1440]) {
        await page.setViewportSize({width, height:750});
        const fits = await page.locator(selector).evaluate(node => {
            const rect = node.getBoundingClientRect();
            if (node.id === 'login-form') {
                const picker = node.querySelector('#login-language').getBoundingClientRect();
                const left = node.querySelector('#login-recovery').getBoundingClientRect();
                const right = node.querySelector('#login-support').getBoundingClientRect();
                if (left.width && (Math.abs(left.y - right.y) > 1 || left.right >= right.left)) return false;
                for (const link of node.querySelectorAll('#login-recovery, #login-support')) {
                    const box = link.getBoundingClientRect();
                    if (box.top < picker.bottom || box.bottom > rect.bottom ||
                        box.left < rect.left || box.right > rect.right) return false;
                }
            }
            return rect.width > 0 && rect.left >= 0 && rect.right <= innerWidth &&
                node.scrollWidth <= node.clientWidth && document.documentElement.scrollWidth <= innerWidth;
        });
        assert.ok(fits, selector + ' should fit at ' + width + 'px');
    }
}

for (const lang of ['ru', 'en']) for (const colorScheme of ['light', 'dark']) {
    test('login help with keyboard and clipboard: ' + lang + ' ' + colorScheme, async t => {
        const secure = colorScheme === 'dark', ru = lang === 'ru';
        const page = await fixture(t, {lang, colorScheme, secure});
        const form = page.locator('#login-form'), dialog = page.locator('dialog#login-help');
        const recovery = form.locator('button#login-recovery[type=button]');
        const support = form.locator('button#login-support[type=button]');
        assert.equal(await recovery.innerText(), ru ? 'Не могу войти' : "Can't sign in");
        assert.equal(await support.innerText(), ru ? 'Центр поддержки' : 'Support center');
        assert.equal(await page.locator('#login-hint').isVisible(), false);
        assert.equal(await page.locator('html').getAttribute('data-theme'), colorScheme);
        const username = form.locator('[name=username]'), password = form.locator('#login-password');
        await username.fill('fixture-user');
        await password.fill('fixture-password');
        await checkWidths(page, '#login-form');
        await page.locator('#login-language').focus();
        await page.keyboard.press('Tab');
        assert.ok(await recovery.evaluate(el => el === document.activeElement));
        await page.keyboard.press('Enter');
        await dialog.waitFor();
        assert.ok(await dialog.evaluate(el => el.contains(document.activeElement)));
        assert.match(await dialog.innerText(), /SSH/);
        assert.equal(await dialog.locator('#login-help-title').innerText(), ru ? 'Сброс пароля панели' : 'Reset panel password');
        if (!ru) assert.doesNotMatch(await dialog.innerText(), /[а-яё]/i);
        assert.equal(await dialog.locator('#login-command').innerText(), command);
        await checkWidths(page, '#login-help');
        await dialog.locator('#login-copy-command').click();
        const status = dialog.locator('#login-copy-status');
        await status.waitFor();
        assert.match(await status.innerText(), ru ? /скопирован/i : /copied/i);
        assert.deepEqual(await page.evaluate(() => window.copies), [[secure ? 'clipboard' : 'copy', command]]);
        await page.keyboard.press('Escape');
        await dialog.waitFor({state:'hidden'});
        assert.ok(await recovery.evaluate(el => el === document.activeElement));
        await page.keyboard.press('Tab');
        assert.ok(await support.evaluate(el => el === document.activeElement));
        await page.keyboard.press('Space');
        await dialog.waitFor();
        assert.equal(await dialog.locator('#login-help-title').innerText(), await support.innerText());
        assert.equal(await dialog.locator('#login-help-version').innerText(), 'TailscaleKeen 1.2.0');
        if (!ru) assert.doesNotMatch(await dialog.innerText(), /[а-яё]/i);
        assert.equal(await dialog.locator('#login-copy-command').isVisible(), false);
        const links = await dialog.locator('a:visible').evaluateAll(nodes => nodes.map(a => a.href));
        for (const suffix of ['', '/issues', '/releases', ru ? '/blob/main/README.ru.md' : '/blob/main/README.md'])
            assert.ok(links.includes(project + suffix), 'Missing link ' + suffix);
        assert.ok(links.some(link => link.split('?')[0] === 'mailto:zhanchuraev.ru@gmail.com'));
        await checkWidths(page, '#login-help');
        await dialog.locator('#login-help-close').click();
        await dialog.waitFor({state:'hidden'});
        assert.ok(await support.evaluate(el => el === document.activeElement));
        assert.equal(await username.inputValue(), 'fixture-user');
        assert.equal(await password.inputValue(), 'fixture-password');
    });
}

test('HTTP copy rejection leaves the exact command selected for manual copy', async t => {
    const page = await fixture(t);
    await page.setViewportSize({width:320, height:568});
    await page.evaluate(() => { window.denyCopy = true; });
    await page.locator('#login-recovery').click();
    await page.locator('#login-copy-command').click();
    assert.deepEqual(await page.evaluate(() => window.copies), [['copy', command]]);
    assert.equal(await page.evaluate(() => window.getSelection().toString()), command);
    const status = page.locator('#login-copy-status');
    assert.ok(await status.isVisible());
    assert.match(await status.innerText(), /вручную|Ctrl\s*\+\s*C|выделен/i);
});

test('a late HTTPS clipboard refusal cannot trigger copying after reopening help', async t => {
    const page = await fixture(t, {secure:true});
    await page.evaluate(() => {
        navigator.clipboard.writeText = () => new Promise((resolve, reject) => {
            window.refuseCopy = () => reject(new DOMException('Denied', 'NotAllowedError'));
        });
    });
    await page.locator('#login-recovery').click();
    await page.locator('#login-copy-command').click();
    await page.keyboard.press('Escape');
    await page.locator('#login-support').click();
    await page.evaluate(() => window.refuseCopy());
    assert.deepEqual(await page.evaluate(() => window.copies), []);
    assert.equal(await page.locator('#login-copy-status').textContent(), '');
    assert.ok(await page.locator('#login-help-version').isVisible());
});

test('initial setup offers support and keeps the password hint without a reset action', async t => {
    const page = await fixture(t, {configured:false, lang:'en'});
    await page.locator('#password-confirm-label').waitFor();
    assert.ok(await page.locator('#login-hint').isVisible());
    assert.equal(await page.locator('#login-recovery').isVisible(), false);
    await page.locator('#login-support').click();
    await page.locator('#login-help').waitFor();
    assert.equal(await page.locator('#login-copy-command').isVisible(), false);
    await page.keyboard.press('Escape');
    assert.ok(await page.locator('#password-confirm-label').isVisible());
});
