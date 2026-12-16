// Playwright routes every request to the fixtures below. No device or router is contacted.
const {before,after,test}=require('node:test');
const {chromium}=require('playwright');
const path=require('node:path');
const assert=require('node:assert/strict');
const web=path.resolve(__dirname,'../web'),origin='http://lan.test';
const a='192.0.2.4 02:00:00:00:00:04',b='192.0.2.5 02:00:00:00:00:05';
const subnet='198.51.100.0/24';
const rule={protocol:'tcpudp',ports:'80,443,8000-8100',schedule:{days:'12345',start:'22:00',end:'02:00',offset:'+05:45'}};
const first='[data-lan-index="0"]',second='[data-lan-index="1"]',summary='.lan-limits summary';
const submit='#lan-access-form [type=submit]';
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL});});
after(async()=>{await browser?.close();});
async function fixture(t,limits,lang='en'){
 const page=await browser.newPage({timezoneId:'Asia/Kathmandu'});
 t.after(()=>page.context().close());
 page.setDefaultTimeout(5000);
 const errors=[],plans=[],cancelled=[];
 page.on('pageerror',e=>errors.push(e.message));
 t.after(()=>assert.deepEqual(errors,[]));
 const lan={mode:'selected',devices:[a,b],bridges:['br0'],device_bridges:{[a]:'br0',[b]:'br0'},subnets:[subnet],
  grants:{[a]:[],[b]:[subnet]},device_modes:{[a]:'all',[b]:'manual'},limits};
 const preview={id:'lan-1',changes:[{name:'Ограничения IPv4 · '+a,before:'Без ограничений',after:'TCP + UDP 80,443,8000-8100 · Пн Вт Ср Чт Пт 22:00–02:00 UTC+05:45'}],
  message:'Проверьте выбранные сегменты и разрешённые подсети.',commands:[]};
 await page.route('**/*',async route=>{
  const url=new URL(route.request().url());
  if(url.origin!==origin)return route.abort();
  if(url.pathname==='/')return route.fulfill({path:path.join(web,'index.html')});
  if(url.pathname.startsWith('/static/'))return route.fulfill({path:path.join(web,url.pathname.slice(8))});
  const reply=json=>route.fulfill({json});
  switch(url.pathname){
  case '/api/session':return reply({configured:true,authenticated:true,version:'1.0',user:'test',csrf:'fixture'});
  case '/api/dashboard':return reply({panel_version:'1.0',system:{},config:{},devices:{},jobs:[],lan_access:lan,lan_access_revision:'rev',
   tailscale:{online:true,backend_state:'Running',version:'1',health:[],prefs:{},self:{},peers:[{ID:'p1',HostName:'Phone',Online:true,TailscaleIPs:['100.64.5.32'],PrimaryRoutes:[subnet]}]}});
  case '/api/lan-segments':return reply([{id:'br0',name:'Home',networks:['192.0.2.0/24']}]);
  case '/api/lan-devices':return reply([a,b].map((d,i)=>({ip:d.split(' ')[0],mac:d.split(' ')[1],bridge:'br0',name:'Laptop '+i})));
  case '/api/actions/plan':plans.push(route.request().postDataJSON());return reply(preview);
  case '/api/actions/cancel':cancelled.push(route.request().postDataJSON());return reply({});
  case '/api/actions/apply':errors.push('Unexpected apply');return reply({});
  default:return reply({});
  }
 });
 await page.goto(origin+'/?lang='+lang+'#lan-access');
 await page.locator(summary).waitFor();
 return {page,plans,cancelled,preview,async plan(){
  await page.locator(submit).click();
  await page.locator('#confirm[open]').waitFor();
  assert.equal(plans.at(-1).lan_revision,'rev');
  assert.equal(plans.at(-1).action,'lan_access');
  return plans.at(-1).params;
 }};
}
test('legacy device grants omit limits. Per-device schedules survive live refresh, preview and device switches',async t=>{
 const {page,plan}=await fixture(t);
 assert.equal(Object.hasOwn(await plan(),'limits'),false);
 await page.keyboard.press('Escape');
 await page.locator(summary).click();
 assert.equal(await page.locator('[data-limit-ports]').isVisible(),false);
 await page.locator('[data-limit-protocol]').selectOption('tcpudp');
 await page.locator('[data-limit-ports]').fill('80, 443,8000-8100');
 await page.locator('[data-limit-scheduled]').check();
 assert.equal(await page.locator('[data-limit-offset]').inputValue(),'+05:45');
 for(const day of [6,7])await page.locator('[data-limit-day="'+day+'"]').click();
 await page.locator('[data-limit-start]').fill('22:00');
 await page.locator('[data-limit-end]').fill('02:00');
 assert.match(await page.locator('[data-limit-overnight]').innerText(),/following day/);
 const warning=page.waitForEvent('dialog');
 await page.evaluate(()=>location.hash='overview');
 await (await warning).dismiss();
 await page.waitForFunction(()=>location.hash==='#lan-access');
 await page.locator('[data-limit-ports]').focus();
 await page.evaluate(()=>refresh(false));
 assert.equal(await page.evaluate(()=>document.activeElement.matches('[data-limit-ports]')),true);
 await page.locator(second).click();
 await page.locator(summary).click();
 await page.locator('[data-limit-protocol]').selectOption('icmp');
 await page.locator(first).click();
 assert.equal(await page.locator('[data-limit-ports]').inputValue(),rule.ports);
 const params=await plan();
 assert.deepEqual(params.limits,{[a]:rule,[b]:{protocol:'icmp',ports:''}});
 assert.deepEqual(params.device_modes,{[a]:'all',[b]:'manual'});
 assert.match(await page.locator('#confirm-changes').innerText(),/IPv4 limits.*Unrestricted.*Mon Tue Wed Thu Fri/s);
 await page.keyboard.press('Escape');
 assert.equal(await page.locator('[data-limit-end]').inputValue(),'02:00');
 assert.equal(await page.evaluate(()=>hasDrafts()),true);
});
test('limits follow automatic sources, clear on deny or removal, and stay out of segment-wide mode',async t=>{
 const {page,plan}=await fixture(t,{[a]:rule,[b]:{protocol:'udp',ports:'53'}});
 await page.locator('[data-lan-mode]').selectOption('peers');
 await page.locator('[data-lan-peer]').selectOption('p1');
 await page.locator('[data-lan-peer-add]').click();
 await page.locator(second).click();
 await page.locator('[data-lan-remove]').click();
 const params=await plan();
 assert.deepEqual(params.limits,{[a]:rule});
 assert.deepEqual(params.peer_grants,{[a]:['p1']});
 await page.keyboard.press('Escape');
 await page.locator('[data-lan-mode]').selectOption('deny');
 assert.equal(await page.locator(summary).count(),0);
 assert.deepEqual((await plan()).limits,{});
 await page.keyboard.press('Escape');
 await page.locator('[data-lan-mode]').selectOption('all');
 assert.match(await page.locator(summary).innerText(),/Unrestricted/);
 await page.locator('.lan-advanced summary').click();
 await page.locator('select[name=mode]').selectOption('all');
 assert.equal(await page.locator(summary).isVisible(),false);
 assert.deepEqual((await plan()).limits,{});
 await page.keyboard.press('Escape');
 await page.locator('select[name=mode]').selectOption('off');
 assert.deepEqual((await plan()).limits,{});
});
test('invalid hidden drafts select the right device and field before preview. Reset clears the last limit',async t=>{
 const {page,plans,plan}=await fixture(t,{[a]:rule},'ru');
 await page.locator(summary).click();
 for(const ports of ['0','65536','80-21','1,2,3,4,5,6,7,8,9']){
  await page.locator('[data-limit-ports]').fill(ports);
  await page.locator(second).click();
  await page.locator(submit).click();
  assert.equal(await page.evaluate(()=>document.activeElement.matches('[data-limit-ports]')),true);
  assert.match(await page.locator('#lan-limit-error').innerText(),/65535/);
 }
 await page.locator('[data-limit-ports]').fill('65535');
 await page.locator('[data-limit-end]').fill('22:00');
 await page.locator(submit).click();
 assert.match(await page.locator('#lan-limit-error').innerText(),/ЧЧ:ММ/);
 for(const day of [1,2,3,4,5])await page.locator('[data-limit-day="'+day+'"]').click();
 await page.locator(submit).click();
 assert.match(await page.locator('#lan-limit-error').innerText(),/день недели/);
 assert.equal(plans.length,0);
 await page.locator('[data-limit-reset]').click();
 assert.deepEqual((await plan()).limits,{});
});
test('one click never applies stale limits if the user edits during preview',async t=>{
 const {page,cancelled,preview}=await fixture(t,{[a]:rule});
 await page.locator(summary).click();
 await page.route('**/api/actions/plan',async route=>{
  await page.locator('[data-limit-ports]').fill('8443');
  await route.fulfill({json:preview});
 });
 await Promise.all([page.waitForResponse('**/api/actions/cancel'),page.locator(submit).click()]);
 assert.deepEqual(cancelled,[{plan_id:'lan-1'}]);
 assert.equal(await page.locator('#confirm').isVisible(),false);
 assert.equal(await page.locator('[data-limit-ports]').inputValue(),'8443');
});
test('unsupported schedule keeps the edited device intact. All protocols can use a fixed offset without ports',async t=>{
 const {page,plan}=await fixture(t,{[a]:rule});
 await page.locator(summary).click();
 await page.locator('[data-limit-protocol]').selectOption('all');
 assert.equal(await page.locator('[data-limit-ports]').isVisible(),false);
 await page.locator('[data-limit-offset]').selectOption('-12:00');
 await page.route('**/api/actions/plan',route=>route.fulfill({status:400,json:{
  error:'Роутер не подтвердил поддержку расписаний xt_time. Проверьте компоненты прошивки'
 }}),{times:1});
 await page.locator(submit).click();
 assert.match(await page.locator('.toast.bad').innerText(),/xt_time schedules/);
 assert.equal(await page.locator('#confirm').isVisible(),false);
 assert.equal(await page.locator('[data-limit-offset]').inputValue(),'-12:00');
 assert.deepEqual((await plan()).limits,{[a]:{protocol:'all',ports:'',schedule:{...rule.schedule,offset:'-12:00'}}});
 await page.keyboard.press('Escape');
 await page.locator('[data-limit-scheduled]').uncheck();
 assert.deepEqual((await plan()).limits,{});
});
test('RU and EN limits fit both themes, small phones and desktop',async t=>{
 for(const lang of ['ru','en']){
  const saved={ports:'443',protocol:'tcp',schedule:{days:'123',end:'16:00',offset:'+03:00',start:'10:00'}};
  const {page}=await fixture(t,{[a]:rule,[b]:saved},lang);
  await page.locator(second).click();
  await page.locator(first).click();
  await page.locator(summary).click();
  const ui=await page.locator('.lan-limits').innerText();
  if(lang==='en')assert.doesNotMatch(ui,/[А-Яа-яЁё]/);
  assert.equal(await page.evaluate(()=>hasDrafts()),false);
  for(const width of [320,390,750,768,1024,1440]){
   await page.setViewportSize({width,height:820});
   await page.evaluate(theme=>document.documentElement.dataset.theme=theme,width%4===0?'light':'dark');
   const overflow=await page.evaluate(()=>[...document.querySelectorAll('.lan-device-area,.lan-device-list,.lan-device-editor,.lan-limits,.lan-limit-fields,.lan-limit-days')].filter(el=>el.scrollWidth>el.clientWidth+1).map(el=>el.className));
   assert.deepEqual(overflow,[],lang+' '+width);
  }
 }
});
