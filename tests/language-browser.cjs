// Run with Playwright installed, e.g. TSK_CHROMIUM_CHANNEL=chrome node --test tests/language-browser.cjs.
const {before, after, test} = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {chromium} = require('playwright');

const web = path.resolve(__dirname, '../web');
const origin = 'http://language.test';
let browser;
before(async () => { browser = await chromium.launch({channel: process.env.TSK_CHROMIUM_CHANNEL}); });
after(async () => { if (browser) await browser.close(); });

async function fixture(t, signedIn) {
    const page = await browser.newPage();
    t.after(() => page.context().close());
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    t.after(() => assert.deepEqual(errors, []));
    await page.route('**/*', async route => {
        const url = new URL(route.request().url());
        if (url.origin !== origin) return route.abort();
        if (url.pathname === '/') return route.fulfill({path: path.join(web,'index.html')});
        if (url.pathname.startsWith('/static/')) return route.fulfill({path: path.join(web,url.pathname.slice(8))});
        const json = (value, status = 200) => route.fulfill({json: value, status});
        switch (url.pathname) {
            case '/api/session': return json({configured:true, authenticated:signedIn, version:'1.2.0', user:'router', csrf:'fixture'});
            case '/api/login': return json({error:'Неверный логин или пароль'},401);
            case '/api/dashboard': return json({
                panel_version:'1.2.0', config:{auth_source:'Отдельная учётная запись панели',port:8092}, system:{},
                tailscale:{backend_state:'Running', online:true, version:'1.0', health:[], prefs:{}, self:{}, peers:[
                    {ID:'peer',HostName:'Устройство',OS:'Linux',TailscaleIPs:['100.64.0.12']} ]},
                devices:{peer:{notes:'Пароль',revision:1}}, jobs:[],
            });
            case '/api/native': return json({available:true,exists:false,tun:'opkgtun0',name:'OpkgTun0'});
            case '/api/lan-segments': case '/api/lan-devices': case '/api/backups': return json([]);
            case '/api/logs': return json([{name:'router',text:'Панель'}]);
            case '/api/egress': return json({choices:[{id:'system',label:'Как настроено в роутере',available:true}],current:{target:'system',label:'Как настроено в роутере'}});
            case '/api/panel-settings': return json({port:8092,username:'router'});
            case '/api/panel-update-status': return json({});
            default: return json({},404);
        }
    });
    return page;
}

test('header wordmark and controls fit without clipping in both languages', async t => {
    const page = await fixture(t, true);
    page.setDefaultTimeout(5000);
    for (const [width, language] of [[320, 'ru'], [390, 'en'], [1024, 'en'], [1440, 'ru']]) {
        await page.setViewportSize({width, height: 800});
        await page.goto(origin + '/?lang=' + language);
        await page.locator('#main h1').waitFor();
        await page.evaluate(() => document.fonts.ready);
        const brand = page.getByRole('link', {name:'TailscaleKeen', exact:true});
        assert.equal(await brand.textContent(), 'TailscaleKeen');
        assert.ok((await page.title()).startsWith('TailscaleKeen'));
        assert.equal(await page.locator('.topbar #refresh, .workspace footer, #last-update').count(), 0);
        const refresh = page.locator('#main.page-overview .page-intro #refresh');
        assert.equal(await refresh.getAttribute('aria-label'), language === 'ru' ? 'Обновить данные' : 'Refresh data');
        assert.ok(await refresh.isVisible());
        const fits = await brand.evaluate(link => {
            const range = document.createRange();
            range.selectNodeContents(link);
            const word = range.getBoundingClientRect();
            const buttons = document.querySelector('.top-actions').getBoundingClientRect();
            const bar = document.querySelector('.topbar').getBoundingClientRect();
            const refresh = document.querySelector('#refresh').getBoundingClientRect();
            return word.left >= 0 && word.right + 3 <= buttons.left && buttons.right <= innerWidth &&
                word.top >= bar.top && word.bottom <= bar.bottom && buttons.top >= bar.top &&
                buttons.bottom <= bar.bottom && refresh.top >= bar.bottom && refresh.right <= innerWidth;
        });
        assert.ok(fits, 'Header width ' + width);

        await page.evaluate(() => { location.hash = 'system'; });
        const stamp = page.locator('#main.page-system #last-update');
        await stamp.waitFor();
        assert.match(await stamp.innerText(), language === 'ru' ? /^Обновлено \d+:\d\d:\d\d/ : /^Updated \d+:\d\d:\d\d/);
        const link = page.locator('#main.page-system a[aria-label*="GitHub"][href="https://github.com/Zhanchuraev/TailscaleKeen"]');
        assert.ok(await link.isVisible());
        assert.ok(await page.locator('#main.page-system').getByText('TailscaleKeen · Entware', {exact:true}).isVisible());
        assert.equal(await page.locator('#refresh').count(), 0);
        assert.ok(await link.evaluate(a => {
            const box = a.getBoundingClientRect();
            return box.left >= 0 && box.right <= innerWidth && document.documentElement.scrollWidth <= innerWidth;
        }), 'System links at ' + width);
    }
});

test('appearance menu keeps the theme selector and closes with the gear or Escape', async t => {
    const page = await fixture(t, true);
    page.setDefaultTimeout(5000);
    for (const [width, language, mode] of [[320, 'ru', 'dark'], [1440, 'en', 'light']]) {
        await page.setViewportSize({width, height:720});
        await page.goto(origin+'/?lang='+language+'#overview');
        const open = page.locator('#theme');
        const menu = page.getByRole('dialog', {name:language === 'ru' ? 'Настройки интерфейса' : 'Interface settings'});
        await open.click();
        await menu.waitFor();
        assert.equal(await menu.locator('h2:visible').count(), 0);
        assert.doesNotMatch(await menu.innerText(), /Автоматический режим использует|Automatic mode follows/);
        assert.ok(await menu.locator('#logout').isVisible());
        const close = menu.locator('#appearance-close');
        assert.ok(await close.getAttribute('aria-label'));
        assert.ok(await close.locator('svg').isVisible());
        assert.equal(await menu.locator('#appearance-language').inputValue(), language);
        await menu.locator('#theme-mode').selectOption(mode);
        assert.equal(await page.locator('html').getAttribute('data-theme'), mode);
        assert.ok(await menu.evaluate(el => el.scrollWidth <= el.clientWidth + 1));
        await close.click();
        await menu.waitFor({state:'hidden'});
        assert.ok(await open.evaluate(el => el === document.activeElement));
        await page.keyboard.press('Enter');
        await menu.waitFor();
        await page.keyboard.press('Escape');
        await menu.waitFor({state:'hidden'});
        assert.ok(await open.evaluate(el => el === document.activeElement));
        if (width > 1024) {
            await open.click();
            await menu.waitFor();
            const box = await menu.boundingBox();
            assert.ok(box.x > 0);
            await page.mouse.click(box.x / 2, box.y + box.height / 2);
            await menu.waitFor({state:'hidden'});
        }
        await open.click();
        await menu.locator('#appearance-search').click();
        await menu.waitFor({state:'hidden'});
        const search = page.locator('#settings-search-input');
        await search.waitFor();
        assert.ok(await search.evaluate(el => el === document.activeElement));
        await page.keyboard.press('Escape');
        await page.locator('#settings-search').waitFor({state:'hidden'});
    }
});

test('appearance menu opens support and remembers language on the current page', async t => {
    const page = await fixture(t, true);
    page.setDefaultTimeout(5000);
    await page.goto(origin+'/?lang=ru#routes');
    const gear = page.locator('#theme');
    const picker = page.locator('#appearance-language');
    const support = page.locator('#login-help');
    await gear.click();
    await page.locator('#appearance-support').click();
    await support.waitFor();
    assert.equal(await support.locator('#login-help-title').innerText(), 'Центр поддержки');
    assert.ok(await support.locator('a[href^="mailto:"]').isVisible());
    assert.equal(await support.locator('#login-copy-command').isVisible(), false);
    await page.keyboard.press('Escape');
    await support.waitFor({state:'hidden'});
    assert.ok(await page.locator('#appearance-support').evaluate(button => button === document.activeElement));
    await picker.selectOption('en');
    await page.locator('html[lang=en] #main.page-routes #routes-form').waitFor();
    await page.reload();
    await page.locator('html[lang=en] #main.page-routes #routes-form').waitFor();
    await gear.click();
    assert.equal(await picker.inputValue(), 'en');
    await page.locator('#appearance-support').click();
    await support.waitFor();
    assert.equal(await support.locator('#login-help-title').innerText(), 'Support center');
    await page.locator('#login-help-close').click();
    await support.waitFor({state:'hidden'});
    assert.ok(await page.locator('#appearance-support').evaluate(button => button === document.activeElement));
});

test('appearance menu preserves a route draft after cancelling a language change', async t => {
    const page = await fixture(t, true);
    page.setDefaultTimeout(5000);
    await page.goto(origin+'/?lang=ru#routes');
    const field = page.locator('#routes-form [name=routes]');
    await field.fill('192.0.2.0/24');
    const prompts = [];
    page.on('dialog', dialog => { prompts.push(dialog.type()); return dialog.dismiss(); });
    await page.locator('#theme').click();
    const picker = page.locator('#appearance-language');
    await picker.selectOption('en');
    assert.deepEqual(prompts, ['confirm']);
    assert.equal(await picker.inputValue(), 'ru');
    assert.equal(await page.locator('html').getAttribute('lang'), 'ru');
    await page.keyboard.press('Escape');
    assert.equal(await field.inputValue(), '192.0.2.0/24');
});

test('overview refresh reloads data once without writes and keeps keyboard focus', async t => {
    const page = await fixture(t, true);
    page.setDefaultTimeout(5000);
    const writes = [];
    let dashboards = 0;
    page.on('request', req => {
        if (req.method() !== 'GET') writes.push(req.method() + ' ' + new URL(req.url()).pathname);
        if (req.url().endsWith('/api/dashboard')) dashboards++;
    });
    await page.goto(origin+'/?lang=en#overview');
    const refresh = page.locator('#main.page-overview #refresh');
    await refresh.focus();
    assert.equal(dashboards, 1);
    const response = page.waitForResponse('**/api/dashboard');
    await page.keyboard.press('Enter');
    await response;
    await page.getByText('Data refreshed', {exact:true}).waitFor();
    assert.equal(dashboards, 2);
    assert.deepEqual(writes, []);
    assert.ok(await refresh.evaluate(button => button === document.activeElement &&
        button.getAttribute('aria-busy') !== 'true' && button.getAttribute('aria-disabled') !== 'true'));
});

test('system update time follows background refresh without overwriting an edited field', async t => {
    const page = await fixture(t, true);
    page.setDefaultTimeout(5000);
    await page.clock.install();
    await page.goto(origin+'/?lang=ru#system');
    const stamp = page.locator('#main.page-system #last-update');
    const field = page.locator('#panel-port-form [name=port]');
    await field.fill('8765');
    const before = await stamp.innerText();
    const response = page.waitForResponse('**/api/dashboard');
    await page.clock.fastForward(5100);
    await response;
    await page.waitForFunction(old => document.querySelector('#last-update')?.innerText !== old, before);
    assert.match(await stamp.innerText(), /^Обновлено \d+:\d\d:\d\d/);
    assert.equal(await field.inputValue(), '8765');
    assert.ok(await field.evaluate(el => el === document.activeElement));
    await page.evaluate(() => { location.hash = 'routes'; });
    await page.locator('#routes-form').waitFor();
    assert.equal(await page.locator('#refresh, #last-update, .workspace footer').count(), 0);
});

test('background refresh retains keyboard focus on a device action', async t => {
    const page = await fixture(t, true);
    await page.clock.install();
    await page.goto(origin + '/#peers');
    const action = page.locator('#main td button').first();
    await action.focus();
    const refreshed = page.waitForResponse(r => r.url().endsWith('/api/dashboard'));
    await page.clock.fastForward(5100);
    await refreshed;
    await page.evaluate(() => new Promise(requestAnimationFrame));
    assert.ok(await action.evaluate(el => el === document.activeElement));
});

for (const lang of ['ru', 'en']) {
    test('web configurator sign-in keeps accessible names and placeholders on mobile and desktop, ' + lang, async t => {
        const page = await fixture(t, false);
        page.setDefaultTimeout(5000);
        const ru = lang === 'ru', form = page.locator('#login-form');
        const heading = ru ? 'Вход в веб-конфигуратор' : 'Sign in to the web configurator';
        const username = ru ? 'Имя пользователя' : 'Username', password = ru ? 'Пароль' : 'Password';
        const reveal = form.locator('#show-password'), secret = form.locator('#login-password');
        for (const width of [320, 1440]) {
            await page.setViewportSize({width, height:800});
            await page.goto(origin + '/?lang=' + lang);
            await form.getByRole('heading', {name:heading, exact:true}).waitFor();
            await page.evaluate(() => document.fonts.ready);
            assert.ok(await form.locator('#login-description').isHidden());
            assert.ok(await form.locator('#password-confirm-label').isHidden());
            assert.equal(await form.locator('#login-language').inputValue(), lang);
            assert.ok(await form.locator('#login-recovery').isVisible());
            assert.ok(await form.locator('#login-support').isVisible());
            assert.ok(await form.evaluate(node => {
                const box = selector => node.querySelector(selector).getBoundingClientRect();
                const card = node.getBoundingClientRect(), user = box('[name=username]');
                const pw = box('#login-password'), eye = box('#show-password');
                return card.left >= 0 && card.right <= innerWidth && node.scrollWidth <= node.clientWidth &&
                    box('h1').bottom <= user.top && user.bottom <= pw.top && pw.bottom <= box('[type=submit]').top &&
                    eye.top >= pw.top && eye.bottom <= pw.bottom && eye.right <= pw.right && eye.left > pw.left;
            }), 'Sign-in form layout at ' + width);
            assert.equal(await form.locator('.field-caption:visible').count(), 0);
            for (const [label, autocomplete, value] of [[username, 'username', 'router'], [password, 'current-password', 'fixture-password']]) {
                const field = form.getByLabel(label, {exact:true});
                assert.equal(await field.getAttribute('placeholder'), label);
                assert.equal(await field.getAttribute('autocomplete'), autocomplete);
                assert.ok(await field.evaluate(el => el.matches(':placeholder-shown')));
                await field.fill(value);
                assert.equal(await field.inputValue(), value);
                assert.equal(await field.evaluate(el => el.matches(':placeholder-shown')), false);
                assert.equal(await form.locator('.field-caption:visible').count(), 0);
            }
            assert.equal(await secret.getAttribute('type'), 'password');
            await reveal.click();
            assert.equal(await secret.getAttribute('type'), 'text');
            assert.equal(await reveal.getAttribute('aria-pressed'), 'true');
            await reveal.press('Space');
            assert.equal(await secret.getAttribute('type'), 'password');
            assert.equal(await reveal.getAttribute('aria-pressed'), 'false');
            assert.equal(await secret.inputValue(), 'fixture-password');
        }
    });
}

test('RU/EN at login persists after reload and translates server validation', async t => {
    const page = await fixture(t,false);
    await page.setViewportSize({width:360,height:720});
    await page.goto(origin);
    await page.locator('#login-form').waitFor();
    assert.equal(await page.locator('html').getAttribute('lang'),'ru');
    const language = page.locator('#login-form #login-language');
    assert.equal(await language.inputValue(),'ru');
    await language.selectOption('en');
    await page.getByRole('heading',{name:'Sign in to the web configurator', exact:true}).waitFor();
    await page.reload();
    assert.equal(await page.locator('html').getAttribute('lang'),'en');
    assert.equal(await language.inputValue(),'en');
    assert.equal(await language.getAttribute('aria-label'),'Language');
    await page.getByLabel('Username',{exact:true}).first().fill('router');
    await page.locator('#login-form [name=password]').fill('bad-password');
    await page.getByRole('button',{name:'Sign in',exact:true}).click();
    await page.getByText('Incorrect username or password',{exact:true}).waitFor();
    page.once('dialog', d => d.dismiss());
    await language.selectOption('ru');
    assert.equal(await page.locator('html').getAttribute('lang'),'en');
    assert.equal(await language.inputValue(),'en');
    assert.equal(await page.locator('#login-form [name=password]').inputValue(),'bad-password');
});

test('account setup keeps language controls clear and identifies a mismatched password', async t => {
    const page=await fixture(t,false);
    await page.route('**/api/session', route=>route.fulfill({json:{configured:false, authenticated:false, version:'1.3.0', csrf:'fixture'}}));
    await page.setViewportSize({width:900,height:390});
    await page.goto(origin+'/?lang=en');
    await page.locator('#password-confirm-label').waitFor();
    assert.equal(await page.locator('#login-title').innerText(),'Create an account');
    assert.ok(await page.locator('#login-description').isVisible());
    assert.equal(await page.locator('#login-description').innerText(),'Choose a separate username and password for TailscaleKeen.');
    assert.equal(await page.locator('#login-password').getAttribute('autocomplete'),'new-password');
    const card=await page.locator('#login-form').boundingBox();
    const submit=await page.locator('#login-form [type=submit]').boundingBox();
    const language=await page.locator('#login-form #login-language').boundingBox();
    const hint=await page.locator('#login-hint').boundingBox();
    assert.ok(language.y>=submit.y+submit.height&&language.y+language.height<=hint.y,
        'language picker should fit between the submit button and the hint on short screens');
    assert.ok(language.x>=card.x&&language.x+language.width<=card.x+card.width);
    assert.equal(await page.locator('#login-language').inputValue(),'en');

    await page.getByLabel('Username',{exact:true}).first().fill('router');
    const password=page.locator('#login-password'), confirmation=page.locator('#login-form [name=password_confirm]');
    await password.fill('fixture-one');
    const visibility=page.locator('#show-password');
    await visibility.focus();
    await page.keyboard.press('Space');
    assert.equal(await password.getAttribute('type'),'text');
    assert.equal(await visibility.getAttribute('aria-pressed'),'true');
    await confirmation.fill('fixture-two');
    await page.locator('#login-form [type=submit]').click();
    assert.equal(await confirmation.evaluate(node=>document.activeElement===node),true);
    assert.equal(await confirmation.getAttribute('aria-invalid'),'true');
    assert.equal(await confirmation.getAttribute('aria-describedby'),'login-error');
    assert.match(await page.locator('#login-error').innerText(),/passwords do not match/i);
    await confirmation.fill('fixture-one');
    assert.equal(await confirmation.getAttribute('aria-invalid'),null);
    assert.equal(await page.locator('#login-error').innerText(),'');
});

for (const initial of ['login', 'setup']) {
    test(initial + ' uses the current form token, including a fresh sign-in after logout', async t => {
        const page = await fixture(t, false);
        page.setDefaultTimeout(5000);
        let configured = initial === 'login', authenticated = false, generation = 0;
        const token = () => 'fixture-form-' + generation;
        await page.route(origin + '/api/session', route => route.fulfill({json: {
            configured, authenticated, version:'1.2.0', user:authenticated ? 'router' : '', csrf:token(),
        }}));
        for (const action of ['login', 'setup', 'logout']) {
            await page.route(origin + '/api/' + action, route => {
                const request = route.request();
                if (request.method() !== 'POST' || request.headers()['x-csrf-token'] !== token()) {
                    return route.fulfill({status:403, json:{error:'Form token mismatch'}});
                }
                generation++;
                authenticated = action !== 'logout';
                configured = true;
                return route.fulfill({json:authenticated ? {authenticated, csrf:token()} : {ok:true}});
            });
        }
        const submit = async (action, selector) => {
            const response = page.waitForResponse(origin + '/api/' + action);
            await page.locator(selector).click();
            assert.equal((await response).status(), 200, action + ' must submit the current form token');
        };
        const signIn = async action => {
            await page.locator('#login-form [name=username]').fill('router');
            await page.locator('#login-password').fill('fixture-password');
            if (action === 'setup') {
                assert.equal(await page.locator('#login-title').innerText(), 'Создание учётной записи');
                assert.ok(await page.locator('#login-description').isVisible());
                assert.equal(await page.locator('#login-description').innerText(), 'Задайте отдельные логин и пароль для TailscaleKeen.');
                await page.locator('#login-form [name=password_confirm]').fill('fixture-password');
            }
            await submit(action, '#login-form [type=submit]');
            await page.locator('#main h1').waitFor();
        };
        await page.goto(origin + '/#peers');
        await signIn(initial);
        await page.locator('#theme').click();
        const freshSession = page.waitForResponse(origin + '/api/session');
        await submit('logout', '#logout');
        await (await freshSession).finished();
        await page.locator('#login-form').waitFor();
        await signIn('login');
        assert.equal(generation, 3);
    });
}

test('language chosen at sign-in translates controls but preserves hostnames, notes and log output', async t => {
    const page=await fixture(t,false);
    let authenticated=false;
    await page.route('**/api/session',route=>route.fulfill({json:{
        configured:true, authenticated, version:'1.2.0', user:'router', csrf:'fixture',
    }}));
    await page.route('**/api/login',route=>{authenticated=true;return route.fulfill({json:{authenticated}});});
    await page.route('**/api/logout',route=>{authenticated=false;return route.fulfill({json:{}});});
    const signIn=async lang=>{
        await page.locator('#login-language').selectOption(lang);
        await page.locator('html[lang="'+lang+'"] #login-form').waitFor();
        await page.locator('#login-form [name=username]').fill('router');
        await page.locator('#login-password').fill('fixture-password');
        await page.locator('#login-form [type=submit]').click();
        await page.locator('#app').waitFor();
        assert.equal(await page.locator('#login-language').isVisible(),false);
        assert.equal(await page.locator('#app [data-language], #app .language-switch, #app #login-language').count(),0);
    };
    await page.goto(origin+'/#peers');
    await signIn('en');
    const title=page.locator('#main h1');
    await page.getByRole('heading',{name:'Devices',exact:true}).waitFor();
    assert.match(await page.locator('.peer-name').last().innerText(),/Устройство/);
    assert.equal(await page.locator('.peer-note').innerText(),'Пароль');
    for (const [hash, heading] of Object.entries({
        overview:'System monitor',exit:'Internet access',routes:'Subnets and DNS','lan-access':'Device access',
        native:'Keenetic connection',diagnostics:'Diagnostics',system:'Client and panel',backups:'Backups',logs:'Logs',
    })) {
        await page.locator('nav a[data-page="'+hash+'"]').click();
        await page.waitForFunction(expected=>document.querySelector('#main h1')?.textContent===expected,heading);
        const main=await page.locator('#main').innerText();
        assert.doesNotMatch(main.replaceAll('Устройство','').replaceAll('Пароль','').replaceAll('Панель',''),/[А-Яа-яЁё]/u,hash);
    }
    await page.waitForFunction(()=>document.querySelector('#logs-output')?.textContent.includes('Панель'));
    await page.locator('#theme').click();
    await page.locator('#logout').click();
    await page.locator('#login-form').waitFor();
    await signIn('ru');
    await page.getByRole('heading',{name:'Журналы',exact:true}).waitFor();
    assert.equal(await title.innerText(),'Журналы');
});

test('English operation previews, health checks and parameterized errors preserve router arguments', async t => {
    const page = await fixture(t,true);
    await page.route('**/api/health', route=>route.fulfill({json:{
        checks:[{label:'Сетевой интерфейс',state:'ok',detail:'Интерфейс клиента существует'}],
        versions:{},resources:{panel_rss_bytes:null,free_bytes:0},
    }}));
    await page.route('**/api/actions/plan', route=>route.fulfill({json:{
        id:'plan',action:'native_create', commands:['interface OpkgTun0'],
        message:'Tailscale кратковременно отключится на время регистрации занятого TUN. Подключение будет зарегистрировано без участия в приоритетах интернета.',
        changes:[{name:'Подключение Keenetic',before:'Отсутствует',after:'OpkgTun0 / Готово'}],
    }}));
    await page.goto(origin+'/?lang=en#native');
    await page.getByRole('button',{name:'Create Tailscale connection'}).click();
    await page.locator('#confirm[open]').waitFor();
    assert.match(await page.locator('#confirm-description').innerText(), /briefly disconnect.*internet priorities/);
    const review=page.getByRole('dialog',{name:'Review changes'});
    await review.waitFor();
    await page.route('**/api/actions/apply', route=>route.fulfill({json:{error:'fixture rejection'},status:409}));
    await review.locator('#confirm-apply').click();
    await review.getByRole('alert').filter({hasText:'fixture rejection'}).waitFor();
    assert.equal(await page.locator('.change-row .before').innerText(),'Missing');
    assert.match(await page.locator('.change-row .after').innerText(), /OpkgTun0 \/ Готово/);
    assert.equal(await page.locator('#confirm-commands').textContent(),'interface OpkgTun0');
    await page.getByRole('button',{name:'Cancel',exact:true}).click();
    await page.locator('nav a[data-page=diagnostics]').click();
    await page.getByRole('button',{name:'Check health',exact:true}).click();
    await page.getByText('The client interface exists',{exact:true}).waitFor();
    const error = await page.evaluate(()=>panelMessage('У сегмента Готово отсутствует IPv4'));
    assert.equal(error,'Segment Готово has no IPv4 address');
});

test('native update failures in Russian and connection errors in English', async t => {
    const page = await fixture(t,true);
    await page.route('**/api/panel-updates?fresh=1', route => route.fulfill({
        status:502, json:{error:'Invalid GitHub release metadata'},
    }));
    await page.goto(origin+'/?lang=ru#system');
    await page.locator('#check-panel-update').click();
    await page.waitForFunction(() => document.querySelector('#panel-update-info')?.textContent === 'GitHub вернул некорректные данные о релизе');
    const russian = await page.evaluate(() => [
        panelMessage('at least 64 MiB of free space required'),
        panelMessage('download returned HTTP 503'),
        panelMessage('Tailscale machine identity changed; client rollback: stderr from service'),
        panelMessage('syslog: SHA256 checksum mismatch'),
    ]);
    assert.deepEqual(russian, [
        'В Entware требуется не менее 64 МиБ свободного места',
        'При загрузке сервер вернул HTTP 503',
        'Изменился идентификатор устройства Tailscale. Ошибка при откате клиента: stderr from service',
        'syslog: SHA256 checksum mismatch',
    ]);
    await page.route('**/api/actions/plan', route => route.fulfill({
        status:409, json:{error:'Цепочка Пример уже существует без записи владельца'},
    }));
    await page.goto(origin+'/?lang=en#native');
    await page.getByRole('button',{name:'Create Tailscale connection'}).click();
    await page.getByText('Chain Пример already exists without an ownership record',{exact:true}).waitFor();
});

test('mobile menu contains keyboard focus and returns it to the destination or trigger', async t => {
    const page = await fixture(t,true);
    await page.setViewportSize({width:360,height:720});
    await page.goto(origin+'/?lang=en#routes');
    const toggle=page.locator('#menu');
    const sidebar=page.locator('.sidebar');
    const focused=()=>page.evaluate(()=>document.activeElement.id||document.activeElement.dataset.page);
    await page.getByRole('heading',{name:'Subnets and DNS'}).waitFor();
    assert.equal(await sidebar.evaluate(e=>e.inert),true);
    await toggle.focus();
    await page.keyboard.press('Enter');
    assert.equal(await focused(),'routes');
    assert.equal(await toggle.getAttribute('aria-label'),'Close menu');
    assert.equal(await page.locator('#main').evaluate(e=>e.inert),true);
    await page.locator('#nav a').last().focus();
    await page.keyboard.press('Tab');
    assert.equal(await focused(),'menu');
    await page.keyboard.press('Tab');
    assert.equal(await focused(),'overview');
    await page.keyboard.press('Escape');
    assert.equal(await focused(),'menu');
    assert.equal(await sidebar.evaluate(e=>e.inert),true);
    await toggle.click();
    await page.locator('#nav [aria-current=page]').click();
    assert.equal(await focused(),'main');
    await toggle.click();
    await page.locator('#nav a[data-page=diagnostics]').click();
    await page.getByRole('heading',{name:'Diagnostics'}).waitFor();
    assert.equal(await focused(),'main');
    assert.equal(await toggle.getAttribute('aria-expanded'),'false');
    assert.equal(await page.locator('#main').evaluate(e=>e.inert),false);
});

test('collapsed desktop navigation exposes group controls and opens the relevant link', async t => {
    const page=await fixture(t,true);
    await page.setViewportSize({width:1280,height:840});
    await page.goto(origin+'/?lang=en#lan-access');
    await page.getByRole('heading',{name:'Device access'}).waitFor();
    assert.equal(await page.locator('#nav button:visible').count(),0);
    await page.locator('#collapse-menu').click();
    const group=page.locator('.nav-group').filter({has:page.locator('[data-page="lan-access"]')});
    const expand=group.getByRole('button');
    assert.equal(await expand.isVisible(),true);
    await expand.focus();
    await page.keyboard.press('Space');
    assert.equal(await page.locator('#nav [data-page="lan-access"]').evaluate(link=>link===document.activeElement),true);
    assert.equal(await page.locator('#nav button:visible').count(),0);
    await page.locator('#collapse-menu').click();
    await page.setViewportSize({width:375,height:720});
    await page.locator('#menu').click();
    await page.setViewportSize({width:1280,height:840});
    await page.waitForFunction(()=>document.querySelector('#menu').getAttribute('aria-expanded')==='false');
    await expand.waitFor();
    assert.equal(await page.locator('#main').evaluate(e=>e.inert),false);
    assert.equal(await expand.evaluate(button=>button===document.activeElement),true);
});

test('device addresses and actions fit their panel on phones and tablets', async t => {
    const page = await fixture(t, true);
    const name = 'x'.repeat(60), ip = 'fd7a:115c:a1e0:ab12:ecbe:8f58:a626:4c01';
    await page.route('**/api/dashboard', route => route.fulfill({json: {
        config: {}, system: {}, panel_version: '1.3.0', devices: {peer: {revision: 1}},
        tailscale: {online: true, backend_state: 'Running', prefs: {}, self: {}, version: '1.0',
            health: [], peers: [{ID: 'peer', HostName: name, Online: true, OS: 'Linux', TailscaleIPs: ['192.0.2.2', ip]}]},
    }}));
    await page.goto(origin+'/?lang=en#peers');
    const address = page.locator('[data-copy-address="'+ip+'"]');
    await address.waitFor();
    await page.evaluate(() => document.fonts.ready);
    for (const width of [320, 375, 768, 1024, 1440]) {
        await page.setViewportSize({width, height: 800});
        const list = page.locator('.device-table-region');
        assert.equal(await list.evaluate(e => e.scrollWidth <= e.clientWidth+1), true, 'list width at '+width);
        assert.equal(await page.getByRole('columnheader').count(), 6);
        assert.equal(await address.isVisible(), true);
    }
    await page.setViewportSize({width: 320, height: 800});
    await page.locator('[data-device="peer"]').focus();
    await page.keyboard.press('Enter');
    await page.getByRole('dialog').getByRole('heading', {name}).waitFor();
});

test('manual refresh respects unsaved routes when the user declines to discard changes', async t => {
    const page = await fixture(t, true);
    let prompts = 0;
    page.on('dialog', dialog => { prompts++; return dialog.dismiss(); });
    await page.goto(origin+'/?lang=ru#routes');
    const field = page.locator('#routes-form [name=routes]');
    await field.fill('192.0.2.0/24');
    assert.equal(await page.locator('#refresh').count(), 0);
    await page.evaluate(() => refresh(true));
    assert.equal(prompts, 1);
    assert.equal(await field.inputValue(), '192.0.2.0/24');
});

test('a late panel log response cannot replace the selected Tailscale log', async t => {
    const page = await fixture(t, true);
    let release;
    const pending = new Promise(resolve => release = resolve);
    await page.route('**/api/logs?*', async route => {
        const kind = new URL(route.request().url()).searchParams.get('kind');
        if (kind === 'panel') await pending;
        return route.fulfill({json: [{name: kind, text: kind}]});
    });
    const requested = page.waitForRequest('**/api/logs?kind=panel');
    await page.goto(origin+'/?lang=ru#logs');
    const first = await requested;
    await page.locator('#log-kind').selectOption('client');
    const output = page.locator('#logs-output');
    await output.filter({hasText: 'client'}).waitFor();
    release();
    await (await first.response())?.finished();
    await page.evaluate(() => new Promise(requestAnimationFrame));
    assert.equal(await page.locator('#log-kind').inputValue(), 'client');
    assert.match(await output.innerText(), /client/);
});

test('double-clicking create backup issues only one request and unlocks the button', async t => {
    const page = await fixture(t, true);
    let release, posts = 0;
    const pending = new Promise(resolve => release = resolve);
    await page.route('**/api/backups', async route => {
        if (route.request().method() === 'POST') {
            posts++;
            await pending;
            return route.fulfill({json: {}});
        }
        return route.fulfill({json: []});
    });
    await page.goto(origin+'/?lang=ru#backups');
    const create = page.locator('#create-backup');
    const requested = page.waitForRequest(r => r.url().endsWith('/api/backups') && r.method() === 'POST');
    await create.dblclick();
    await requested;
    const refreshed = page.waitForResponse(r => r.url().endsWith('/api/backups') && r.request().method() === 'GET');
    release();
    await refreshed;
    await page.locator('#create-backup:enabled').waitFor();
    assert.equal(posts, 1);
});

test('a route preview must match the current editor contents', async t => {
    const page = await fixture(t, true);
    let release, cancelled = 0;
    const pending = new Promise(resolve => release = resolve);
    await page.route('**/api/actions/plan', async route => {
        const params = route.request().postDataJSON().params;
        await pending;
        return route.fulfill({json: {
            id: 'preview', changes: [{name: 'Routes', before: [], after: params.routes}],
            commands: [], message: 'Test',
        }});
    });
    await page.route('**/api/actions/cancel', route => {
        assert.equal(route.request().postDataJSON().plan_id, 'preview');
        cancelled++;
        return route.fulfill({json: {}});
    });
    await page.goto(origin+'/?lang=ru#routes');
    const field = page.locator('#routes-form [name=routes]');
    await field.fill('192.0.2.0/24');
    const requested = page.waitForRequest('**/api/actions/plan');
    await page.locator('#routes-form [type=submit]').click();
    await requested;
    const editable = await field.isEditable();
    if (editable) await field.fill('203.0.113.0/24');
    release();
    await page.waitForFunction(() => !preparingPlan);
    if (editable) {
        assert.equal(await field.inputValue(), '203.0.113.0/24');
        assert.equal(await page.locator('#confirm-apply').isVisible(), false);
        assert.equal(cancelled, 1);
    } else {
        await page.locator('#confirm[open]').waitFor();
        assert.equal(await field.inputValue(), '192.0.2.0/24');
    }
});

test('discard is local to one settings form and a cancelled navigation keeps the rest', async t => {
    const page = await fixture(t,true);
    page.on('dialog',dialog=>dialog.dismiss());
    await page.goto(origin+'/?lang=en#routes');
    const field = page.locator('#routes-form [name=routes]');
    await field.fill('192.0.2.0/24');
    await page.locator('#dns-form [name=accept_dns]').click();
    await page.locator('#routes-form .draft-actions button').click();
    assert.equal(await field.inputValue(),'');
    assert.equal(await page.locator('#dns-form .draft-actions').isVisible(),true);
    await page.locator('nav a[data-page=logs]').click();
    await page.waitForFunction(()=>location.hash==='#routes');
    assert.equal(await page.locator('#dns-form [name=accept_dns]').isChecked(),true);
    await page.locator('#dns-form .draft-actions button').click();
    assert.equal(await page.locator('#dns-form [name=accept_dns]').isChecked(),false);
    await page.locator('nav a[data-page=logs]').click();
    await page.locator('#log-kind').waitFor();
});

test('logout clears the current view and a late dashboard cannot restore it', async t => {
    const page=await fixture(t,true);
    await page.goto(origin+'/?lang=en#routes');
    await page.locator('#routes-form [name=routes]').fill('192.0.2.0/24');
    let release;
    const pending=new Promise(resolve=>release=resolve);
    await page.route('**/api/dashboard',async route=>{
        await pending;
        return route.fulfill({json:{tailscale:{online:true,peers:[],prefs:{},self:{}}}});
    });
    await page.route('**/api/logout',route=>route.fulfill({json:{}}));
    await page.route('**/api/session',route=>route.fulfill({json:{authenticated:false,configured:true}}));
    const requested=page.waitForRequest('**/api/dashboard');
    await page.evaluate(() => { window.lateRefresh = refresh(); });
    await requested;
    await page.locator('#theme').click();
    await page.locator('#logout').click();
    await page.locator('#login-screen').waitFor();
    release();
    await page.evaluate(() => window.lateRefresh);
    assert.equal(await page.locator('#main').innerHTML(),'');
    assert.equal(await page.evaluate(()=>data===null&&!hasDrafts()),true);
});

test('offline client and unreachable panel have distinct states, retry keeps route edits', async t => {
    const page=await fixture(t,true);
    page.setDefaultTimeout(5000);
    await page.goto(origin+'/?lang=en#routes');
    const field=page.locator('#routes-form [name=routes]');
    await field.fill('192.0.2.0/24');
    let reachable=false;
    await page.route('**/api/dashboard',route=>reachable?route.fulfill({json:{
        panel_version:'1.2.0',tailscale:{backend_state:'Running',online:false,version:'1.0',prefs:{},peers:[],self:{}}
    }}):route.abort());
    await page.evaluate(() => refresh());
    await page.locator('#connection-warning').waitFor();
    assert.equal(await page.locator('#live-state').innerText(),'No response');
    assert.equal(await page.locator('#toasts .toast').count(),0);
    assert.match(await page.locator('#connection-warning').innerText(),/last known data/i);
    reachable=true;
    await page.locator('#connection-warning button').click();
    await page.locator('#connection-warning').waitFor({state:'hidden'});
    assert.equal(await page.locator('#live-state').innerText(),'Offline');
    assert.equal(await page.locator('.sidebar-bottom').count(),0);
    assert.equal(await field.inputValue(),'192.0.2.0/24');
});
