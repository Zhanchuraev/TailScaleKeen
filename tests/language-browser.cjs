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

test('RU/EN at login persists after reload and translates server validation', async t => {
    const page = await fixture(t,false);
    await page.setViewportSize({width:360,height:720});
    await page.goto(origin);
    await page.locator('#login-form').waitFor();
    assert.equal(await page.locator('html').getAttribute('lang'),'ru');
    const english = page.locator('#login-screen [data-language=en]');
    await english.click();
    await page.getByRole('heading',{name:'Sign in to the Tailscale panel'}).waitFor();
    await page.reload();
    assert.equal(await page.locator('html').getAttribute('lang'),'en');
    assert.equal(await english.getAttribute('aria-pressed'),'true');
    await page.getByLabel('Username',{exact:true}).first().fill('router');
    await page.locator('#login-form [name=password]').fill('bad-password');
    await page.getByRole('button',{name:'Sign in',exact:true}).click();
    await page.getByText('Incorrect username or password',{exact:true}).waitFor();
    page.once('dialog', d => d.dismiss());
    await page.locator('#login-screen [data-language=ru]').click();
    assert.equal(await page.locator('html').getAttribute('lang'),'en');
    assert.equal(await page.locator('#login-form [name=password]').inputValue(),'bad-password');
});

test('English pages translate controls but preserve hostnames, notes and log output', async t => {
    const page=await fixture(t,true);
    await page.goto(origin+'/#peers');
    const toggle=page.locator('#app [data-language=en]');
    await toggle.click();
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
    await page.locator('#app [data-language=ru]').click();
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
