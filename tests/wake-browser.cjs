// All requests are intercepted. No router, network sender, or real LAN is used.
const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require('playwright');
const web=path.resolve(__dirname,'../web'),origin='http://wake.test';
const name='<img src=x onerror=alert(1)> '+'д'.repeat(43);
const asleep={id:'a'.repeat(64),name,mac:'02:00:00:00:00:04',ip:'192.0.2.4',bridge:'br0',state:'offline'};
const online={...asleep,id:'b'.repeat(64),mac:'02:00:00:00:00:05',ip:'192.0.2.5',state:'online'};
const saved={...asleep,id:'c'.repeat(64),mac:'02:00:00:00:00:06',ip:'192.0.2.6',state:'saved'};
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL})});
after(async()=>{await browser?.close()});

async function fixture(t,width=1280,lang='ru'){
 const page=await browser.newPage({viewport:{width,height:790},colorScheme:width===320?'dark':'light'});
 page.setDefaultTimeout(5200);
 const errors=[],state={rows:[asleep,saved,online],plans:[],apply:[],cancels:[],reads:0};
 page.on('pageerror',err=>errors.push(err.message));
 t.after(async()=>{await page.context().close();assert.deepEqual(errors,[])});
 await page.route('**/*',async r=>{
  const req=r.request(),u=new URL(req.url()),send=(json,status=200)=>r.fulfill({json,status});
  if(u.origin!==origin){errors.push(u.origin);return r.abort()}
  if(u.pathname==='/')return r.fulfill({path:path.join(web,'index.html'),headers:{'Content-Security-Policy':"default-src 'self'; style-src 'self' 'unsafe-inline'"}});
  if(u.pathname.startsWith('/static/'))return r.fulfill({path:path.join(web,u.pathname.slice(8))});
  if(u.pathname.startsWith('/api/actions/')){
   assert.equal(req.method(),'POST');
   assert.equal(req.headers()['x-csrf-token'],'fixture');
  }
  switch(u.pathname){
   case '/api/session':return send({configured:true,authenticated:true,version:'1.14.0',user:'fixture',csrf:'fixture'});
   case '/api/dashboard':return send({panel_version:'1.14.0',config:{auth_source:'Local',tun:'opkgtun0',port:8092},system:{uptime:300},metrics:{rx_bytes:12000,tx_bytes:3000},
    tailscale:{monitor_epoch:'first',backend_state:'Running',online:true,version:'1.106.6',health:[],prefs:{RouteAll:true,ControlURL:'https://controller.test'},self:{ID:'self',HostName:'Router'},peers:[]},devices:{},jobs:[]});
   case '/api/update-notices':return send({client:{status:'ok'},panel:{status:'ok'}});
   case '/api/wake':
    assert.equal(req.method(),'GET');
    state.reads++;
    if(state.failed)return send({error:'Не удалось проверить клиентов и сегменты Keenetic. Wake-on-LAN недоступен.'},503);
    return send(state.rows);
   case '/api/actions/plan':
    state.plans.push(req.postDataJSON());
    if(state.stale)return send({error:'Сведения об устройстве или сегменте изменились. Обновите список устройств.'},409);
    state.chosen=state.rows.find(device=>device.id===req.postDataJSON().params.target);
    return send({id:'review',action:'wake',device:state.chosen,changes:[],commands:[],message:'Роутер отправит один пакет Wake-on-LAN в выбранный сегмент. Проверьте MAC сетевой карты.'});
   case '/api/actions/cancel':state.cancels.push(req.postDataJSON());return send({});
   case '/api/actions/apply':
    state.apply.push(req.postDataJSON());
    if(state.lost)return r.abort('failed');
    return send({id:'operation'});
   case '/api/jobs/operation':return send({state:'done',label:'Пробуждение по сети',result:{message:'Пакет отправлен. Включение устройства пока не подтверждено.',target:state.chosen.id,identity:state.chosen.identity}});
   default:errors.push(u.pathname);return send({},404);
  }
 });
 await page.goto(origin+'/?lang='+lang+'#peers');
 await page.locator('#wake-open').waitFor();
 return {page,state};
}

async function choose(page){
 await page.click('#wake-open');
 await page.selectOption('#wake-client',asleep.id);
 await page.click('#wake-review');
}
async function fits(page,selector){
 assert.ok(await page.locator(selector).evaluate(el=>el.scrollWidth<=el.clientWidth+1&&el.getBoundingClientRect().right<=innerWidth+1),selector+' overflow');
}
for(const [width,lang] of [[1280,'ru'],[320,'en'],[375,'ru']]){
 test('Wake-on-LAN, explicit review and optional status check at '+width,async t=>{
  const {page,state}=await fixture(t,width,lang);
  assert.equal(state.reads,0);
  await page.click('#wake-open');
  await page.selectOption('#wake-client',online.id);
  assert.ok(await page.isDisabled('#wake-review'));
  await page.selectOption('#wake-client',saved.id);
  assert.match(await page.innerText('#wake-info'),lang==='en'?/Status unknown/:/Статус неизвестен/);
  await page.selectOption('#wake-client',asleep.id);
  assert.match(await page.innerText('#wake-info'),/02:00:00:00:00:04/);
  assert.equal(await page.locator('#wake-dialog img').count(),0);
  await fits(page,'#wake-dialog');
  assert.equal(state.apply.length,0);
  await page.click('#wake-review');
  await page.locator('#confirm[open]').waitFor();
  await fits(page,'#confirm');
  assert.match(await page.innerText('#confirm-title'),lang==='en'?/Wake this device/:/Разбудить устройство/);
  assert.match(await page.innerText('#confirm-changes'),/br0/);
  assert.equal(await page.locator('#confirm img').count(),0);
  assert.deepEqual(state.plans,[{action:'wake',params:{target:asleep.id}}]);
  assert.equal(state.apply.length,0);
  await page.locator('#confirm-apply').evaluate(button=>{button.click();button.click()});
  await page.locator('#wake-check').waitFor();
  assert.match(await page.innerText('#job-result'),lang==='en'?/not yet been confirmed/:/пока не подтверждено/);
  await fits(page,'#job-dialog');
  await page.click('#wake-check');
  await page.locator('#job-result p').filter({hasText:lang==='en'?/in a minute/:/через минуту/}).waitFor();
  state.rows=[{...asleep,state:'online'}];
  await page.click('#wake-check');
  await page.locator('#job-result p').filter({hasText:lang==='en'?/sees the device online/:/Роутер видит устройство/}).waitFor();
  assert.equal(state.reads,3);
  assert.deepEqual(state.apply,[{plan_id:'review'}]);
 });
}
test('cancel and stale preview never send a wake action',async t=>{
 const {page,state}=await fixture(t);
 await choose(page);
 await page.click('#confirm .dialog-actions [value=cancel]');
 await page.locator('#confirm[open]').waitFor({state:'hidden'});
 state.stale=true;
 await choose(page);
 await page.locator('#toasts').filter({hasText:/Сведения об устройстве/}).waitFor();
 assert.deepEqual(state.cancels,[{plan_id:'review'}]);
 assert.equal(state.apply.length,0);
});
test('unknown outcome cannot replay the packet',async t=>{
 const {page,state}=await fixture(t);
 state.lost=true;
 await choose(page);
 await page.click('#confirm-apply');
 await page.locator('#confirm-error').filter({hasText:/Результат пока неизвестен/}).waitFor();
 assert.ok(await page.isHidden('#confirm-apply'));
 await page.keyboard.press('Escape');
 assert.equal(state.cancels.length,0);
 assert.equal(state.apply.length,1);
});
test('refresh rejects missing device and unsupported firmware',async t=>{
 const {page,state}=await fixture(t,375,'en');
 await page.click('#wake-open');
 await page.selectOption('#wake-client',asleep.id);
 state.rows=[];
 await page.click('#wake-refresh');
 await page.locator('#wake-info').filter({hasText:/No eligible devices/}).waitFor();
 assert.ok(await page.isDisabled('#wake-review'));
 state.failed=true;
 await page.click('#wake-refresh');
 await page.locator('#wake-info').filter({hasText:/Wake-on-LAN is unavailable/}).waitFor();
 assert.ok(await page.isDisabled('#wake-review'));
 assert.equal(state.plans.length,0);
 assert.equal(state.apply.length,0);
});

const unknown={...asleep,ip:'',identity:'1'.repeat(64),manual_bridge:true,subnet:'192.0.2.0/24'};
const office={...unknown,id:'d'.repeat(64),identity:'2'.repeat(64),bridge:'br12',subnet:'198.51.100.0/25, 198.51.100.128/25'};
for(const [width,lang] of [[320,'ru'],[390,'en']]){
 test('offline without IPv4 uses one MAC option and one explicit segment at '+width,async t=>{
  const {page,state}=await fixture(t,width,lang);
  state.rows=[unknown,saved,office];
  await page.click('#wake-open');
  await page.selectOption('#wake-client',unknown.id);
  assert.equal(await page.locator('#wake-client option').count(),3); // placeholder + two MACs
  assert.equal(await page.locator('#wake-bridge option').count(),3);
  assert.match(await page.innerText('#wake-segment'),lang==='en'?/no saved segment/:/не помнит сегмент/);
  assert.match(await page.innerText('#wake-info'),lang==='en'?/IPv4 address unknown/:/IPv4 неизвестен/);
  assert.doesNotMatch(await page.innerText('#wake-info'),/br0/);
  assert.equal(await page.inputValue('#wake-bridge'),'');
  assert.ok(await page.isDisabled('#wake-review'));
  assert.equal(state.plans.length,0);
  await page.selectOption('#wake-bridge',office.id);
  await fits(page,'#wake-dialog');
  assert.match(await page.innerText('#wake-info'),/br12 · 198\.51\.100\.0\/25/);
  assert.equal(state.plans.length,0);
  await page.click('#wake-review');
  await page.locator('#confirm[open]').waitFor();
  await fits(page,'#confirm');
  assert.match(await page.innerText('#confirm-changes'),/02:00:00:00:00:04.*br12/s);
  assert.doesNotMatch(await page.innerText('#confirm-changes'),/br0/);
  assert.deepEqual(state.plans,[{action:'wake',params:{target:office.id}}]);
  assert.equal(state.apply.length,0);
  await page.click('#confirm-apply');
  await page.locator('#wake-check').waitFor();
  // Same MAC on another LAN must not confirm this request.
  state.rows=[{...unknown,id:'e'.repeat(64),ip:'192.0.2.4',state:'online'}];
  await page.click('#wake-check');
  await page.locator('#job-result p').filter({hasText:lang==='en'?/details changed/:/изменились/}).waitFor();
  state.rows=[{...office,id:'f'.repeat(64),ip:'198.51.100.4',state:'online',manual_bridge:false}];
  await page.click('#wake-check');
  await page.locator('#job-result p').filter({hasText:/198\.51\.100\.4/}).waitFor();
  assert.match(await page.innerText('#job-result'),lang==='en'?/sees the device online/:/Роутер видит устройство/);
  assert.deepEqual(state.apply,[{plan_id:'review'}]);
 });
}
test('a single manual segment requires a fresh choice on refresh. Known LAN needs no IPv4',async t=>{
 const {page,state}=await fixture(t);
 const known={...saved,ip:'',manual_bridge:false,state:'offline'};
 state.rows=[unknown,known];
 await page.click('#wake-open');
 await page.selectOption('#wake-client',unknown.id);
 assert.ok(await page.isDisabled('#wake-review'));
 await page.selectOption('#wake-bridge',unknown.id);
 assert.ok(await page.isEnabled('#wake-review'));
 await page.click('#wake-refresh');
 await page.locator('#wake-bridge').waitFor();
 assert.equal(await page.inputValue('#wake-bridge'),'');
 assert.ok(await page.isDisabled('#wake-review'));
 await page.selectOption('#wake-client',known.id);
 assert.ok(await page.isHidden('#wake-bridge'));
 assert.ok(await page.isEnabled('#wake-review'));
 assert.match(await page.innerText('#wake-info'),/IPv4 неизвестен.*br0/s);
 await page.click('#wake-review');
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'wake',params:{target:known.id}}]);
 assert.equal(state.apply.length,0);
});
