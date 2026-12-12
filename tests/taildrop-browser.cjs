// TSK_CHROMIUM_CHANNEL=chrome node --test tests/taildrop-browser.cjs
const {before, after, test} = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {chromium} = require('playwright');

const web = path.resolve(__dirname, '../web');
const origin = 'http://drop.test';
let browser;
before(async () => { browser = await chromium.launch({channel: process.env.TSK_CHROMIUM_CHANNEL}); });
after(async () => { if (browser) await browser.close(); });

async function fixture(t,lang='ru',width=1440) {
    const page = await browser.newPage({viewport:{width,height:850}});
    page.setDefaultTimeout(5500);
    t.after(() => page.context().close());
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    t.after(() => assert.deepEqual(errors, []));
    const state={calls:[],targets:[{id:'51',name:'iPhone',ip:'100.101.102.103'}],
        files:[{name:'Июль & #1.zip',size:17029}],path:'/opt/var/lib/tailscale/files/test-uid-1'};
    await page.route('**/*', async route => {
        const req=route.request(),url = new URL(req.url());
        if (url.origin !== origin) return route.abort();
        if (url.pathname === '/') return route.fulfill({path: path.join(web,'index.html')});
        if (url.pathname.startsWith('/static/')) return route.fulfill({path: path.join(web,url.pathname.slice(8))});
        const json = (value, status = 200) => route.fulfill({json:value,status});
        switch(url.pathname) {
            case '/api/session': return json({configured:true,authenticated:true,version:'1.8.0',user:'router',csrf:'fixture'});
            case '/api/dashboard':return json({panel_version:'1.8.0',config:{port:8092},system:{},tailscale:{backend_state:'Running',online:true,version:'1.106.4',health:[],prefs:{},self:{},peers:[]},devices:{},jobs:[]});
            case '/api/update-notices':return json({});
            case '/api/taildrop':return json({path:state.path,files:state.files,targets:state.targets,limit:2**31});
            case '/api/taildrop/forward':case '/api/taildrop/send':
                state.calls.push({path:url.pathname,query:Object.fromEntries(url.searchParams),csrf:req.headers()['x-csrf-token'],method:req.method(),content:req.headers()['content-type']});
                return state.fail ? json({error:'Получатель недоступен. Обновите список устройств.'},409):json({ok:true});
            default:return json({},404);
        }
    });
    await page.goto(origin+'/?lang='+lang+'#files');
    await page.locator('#drop-list .drop-row').waitFor();
    return {page,state};
}

test('Taildrop inbox can be forwarded without moving or copying it to the browser',async t=>{
    const {page,state}=await fixture(t);
    assert.equal(await page.locator('#nav a[href="#files"]').innerText(),'Файлы');
    assert.equal(await page.locator('#drop-dir code').innerText(),state.path);
    const download=new URL(await page.locator('.drop-row a').getAttribute('href'),origin);
    assert.equal(download.pathname,'/api/taildrop/download');
    assert.equal(download.searchParams.get('name'),state.files[0].name);
    const send=page.locator('#drop-send [type=submit]');
    await page.locator('[data-forward]').click();
    assert.equal(await send.isDisabled(),true);
    await page.locator('#drop-target').selectOption('51');
    await send.click();
    await page.getByText('Файл отправлен.',{exact:false}).waitFor();
    assert.deepEqual(state.calls,[{path:'/api/taildrop/forward',query:{target:'51',name:state.files[0].name,size:'17029'},csrf:'fixture',method:'POST',content:'application/octet-stream'}]);
    assert.equal(await page.locator('.drop-row').count(),1);
    assert.equal(await send.isDisabled(),true);
});

test('English file upload confirms delivery, retains the choice on errors and handles offline recipients',async t=>{
    const {page,state}=await fixture(t,'en');
    await page.locator('#drop-file').setInputFiles({name:'sample.json',mimeType:'application/json',buffer:Buffer.from('123')});
    await page.locator('#drop-target').selectOption('51');
    state.fail=true;
    await page.getByRole('button',{name:'Send',exact:true}).click();
    await page.getByText('The recipient is unavailable. Refresh the device list.').waitFor();
    assert.match(await page.locator('#drop-filename').innerText(),/sample.json/);
    assert.deepEqual(state.calls[0],{path:'/api/taildrop/send',query:{name:'sample.json',size:'3',target:'51'},csrf:'fixture',method:'POST',content:'application/octet-stream'});
    state.fail=false;
    await page.getByRole('button',{name:'Send',exact:true}).click();
    await page.getByText('File sent. sample.json').waitFor();
    state.targets=[];
    await page.locator('#drop-refresh').click();
    await page.getByText('No recipients available.',{exact:false}).waitFor();
    assert.equal(await page.locator('#drop-target').isDisabled(),true);
});

test('Taildrop stays readable on narrow screens and treats untrusted file names as text',async t=>{
    const {page,state}=await fixture(t,'en',320);
    state.files=[{name:'<img src=bad>'+('x'.repeat(200))+' & %.zip',size:0}];
    state.path='/opt/var/lib/tailscale/files/'+'a'.repeat(85);
    await page.locator('#drop-refresh').click();
    await page.locator('.drop-row bdi').getByText('<img src=bad>',{exact:false}).waitFor();
    assert.equal(await page.locator('.drop-row img').count(),0);
    await page.locator('[data-forward]').click();
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    await page.locator('#drop-clear').click();
    assert.equal(await page.locator('#drop-filename').textContent(),'');
});

test('Taildrop preserves a pending transfer across navigation and waits for explicit retry',async t=>{
    const {page}=await fixture(t,'en');
    let release, calls=0;
    const pending=new Promise(resolve=>release=resolve);
    await page.route('**/api/taildrop/send?*',async route=>{
        calls++;
        if(calls===1){
            await pending;
            return route.fulfill({status:409,json:{error:'Transfer cancelled'}});
        }
        return route.fulfill({json:{ok:true}});
    });
    await page.locator('#drop-file').setInputFiles({name:'sample.json',mimeType:'application/json',buffer:Buffer.from('123')});
    await page.locator('#drop-target').selectOption('51');
    const send=page.locator('#drop-send [type=submit]');
    const started=page.waitForRequest('**/api/taildrop/send?*');
    await send.click();
    await started;
    await page.locator('nav a[data-page=overview]').click();
    await page.locator('.page-overview').waitFor();
    await page.locator('nav a[data-page=files]').click();
    await page.locator('#drop-list .drop-row').waitFor();
    assert.match(await page.locator('#drop-filename').innerText(),/sample.json/);
    assert.equal(await page.locator('#drop-target').inputValue(),'51');
    assert.equal(await send.isDisabled(),true);
    release();
    await page.locator('#drop-result.error').waitFor();
    assert.equal(calls,1);
    await send.click();
    await page.getByText('File sent. sample.json').waitFor();
    assert.equal(calls,2);
});
