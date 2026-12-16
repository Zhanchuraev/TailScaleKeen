// Public route changes are tested without a live router or DNS traffic.
const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require('playwright');
const web=path.resolve(__dirname,'../web'),origin='http://selected-routes.test';
const form='#public-routes-form',enabled=form+' [name=enabled]',entries=form+' textarea';
const submit=form+' [type=submit]',manual='#routes-form textarea',accept='#accept-routes-form input';
const revision='1'.repeat(64);
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL})});
after(async()=>{await browser?.close()});

async function fixture(t,{width=1280,lang='en',version='1.17.0',overrides={},status=200}={}){
 const page=await browser.newPage({viewport:{width,height:820}});
 page.setDefaultTimeout(5000);
 const state={network:'self',reads:0,egress:0,plans:[],applies:[],cancels:[],polls:0,status};
 const view={revision,enabled:false,entries:[],owned:[],accept:false,lan_required:false,
  drift:false,degraded:false,pending:false,...overrides};
 const prefs={AdvertiseRoutes:['0.0.0.0/0','::/0','192.168.10.0/24',...(view.owned||[])],
  RouteAll:view.accept,NoSNAT:false,StatefulFiltering:false,ExitNodeID:''};
 const errors=[];
 page.on('pageerror',e=>errors.push(e.message));
 t.after(async()=>{await page.context().close();assert.deepEqual(errors,[])});
 await page.route('**/*',async r=>{
  const req=r.request(),url=new URL(req.url()),send=(json,status=200)=>r.fulfill({json,status});
  if(url.origin!==origin||url.pathname!=='/'&&url.search){errors.push(req.url());return r.abort()}
  if(url.pathname==='/')return r.fulfill({path:path.join(web,'index.html')});
  if(url.pathname.startsWith('/static/'))return r.fulfill({path:path.join(web,url.pathname.slice(8))});
  if(url.pathname.startsWith('/api/actions/')){
   assert.equal(req.method(),'POST');
   assert.equal(req.headers()['x-csrf-token'],'fixture');
  }else assert.equal(req.method(),'GET');
  switch(url.pathname){
   case '/api/session':return send({configured:true,authenticated:true,user:'fixture',csrf:'fixture',version});
   case '/api/dashboard':return send({panel_version:version,config:{auth_source:'Local',tun:'opkgtun8',port:8092},system:{},devices:{},jobs:[],
    tailscale:{backend_state:'Running',online:true,version:'1.106.6',health:[],self:{ID:state.network},prefs,peers:[]}});
   case '/api/update-notices':return send({client:{status:'ok'},panel:{status:'ok'}});
   case '/api/egress':
    state.egress++;
    return send({current:{target:'system',label:'Как настроено в роутере'},choices:[
     {id:'system',label:'Как настроено в роутере',available:true},
     {id:'xkeen-rules',label:'XKeen — по правилам роутера',kind:'xkeen-rules',ipv6:false,available:true}]});
   case '/api/public-routes':
    state.reads++;
    if(state.blockRead)await state.blockRead;
    return send(view,state.status);
   case '/api/actions/plan':{
    const body=req.postDataJSON();
    state.plans.push(body);
    if(state.blockPlan)await state.blockPlan;
    if(state.stale)return send({error:'Настройки или профиль изменились. Обновите список маршрутов.'},409);
    const response={id:'review'+state.plans.length,commands:[],message:'OK',changes:[]};
    if(body.action==='public_routes'){
     const before=prefs.AdvertiseRoutes.filter(x=>!x.endsWith('/0'));
     const after=before.filter(x=>!view.owned.includes(x));
     if(body.params.enabled)after.push('1.1.1.1/32');
     response.message='Изменятся объявления IPv4. Адреса доменов обновляются автоматически. Один адрес могут использовать несколько сайтов. Проверьте одобрение и доступ на сервере.';
     response.changes=[
      {name:'Раздавать маршруты',before:view.enabled,after:body.params.enabled},
      {name:'Список адресов и доменов',before:view.entries,after:state.mismatch?['wrong.example.org']:body.params.entries},
      {name:'Объявляемые подсети',before,after}];
    }
    return send(response);
   }
   case '/api/actions/cancel':state.cancels.push(req.postDataJSON());return send({});
   case '/api/actions/apply':{
    state.applies.push(req.postDataJSON());
    const {action,params}=state.plans.at(-1);
    if(action==='public_routes'){
     prefs.AdvertiseRoutes=prefs.AdvertiseRoutes.filter(x=>!view.owned.includes(x));
     Object.assign(view,params,{revision:String(state.applies.length+1).repeat(64),owned:params.enabled?['1.1.1.1/32']:[]});
     prefs.AdvertiseRoutes.push(...view.owned);
    }
    if(state.lost)return r.abort('failed');
    return send({id:'job'});
   }
   case '/api/jobs/job':
    state.polls++;
    return send({state:'done',label:'Раздавать маршруты',result:{saved:true}});
   default:errors.push(url.pathname);return send({},404);
  }
 });
 await page.goto(origin+'/?lang='+lang+'#routes');
 await page.locator('#routes-form').waitFor();
 if(version==='1.17.0')await page.locator('#public-content[aria-busy=false]').waitFor({state:'attached'});
 return {page,state,view,prefs};
}
async function fits(page){
 const overflow=await page.evaluate(()=>[document.documentElement.scrollWidth-innerWidth,
  ...[...document.querySelectorAll('#route-directions,#public-routes,#public-content,#egress-form,dialog[open]')].map(e=>e.scrollWidth-e.clientWidth)]);
 assert.ok(overflow.every(n=>n<2),JSON.stringify(overflow));
}
async function prepare(page,text='Docs.Example.Org.'){
 await page.fill(entries,text);
 await page.check(enabled);
 await page.click(submit);
}
async function review(page){
 await page.locator('#confirm[open]').waitFor();
}
async function apply(page){
 const refreshed=page.waitForResponse('**/api/public-routes');
 await page.locator('#confirm-apply').evaluate(button=>{button.click();button.click()});
 await refreshed;
 await page.locator(form).waitFor();
}

for(const [width,lang] of [[320,'ru'],[390,'en'],[1024,'en'],[1440,'ru']]){
 test('independent selected routes at '+width+' '+lang,async t=>{
  const {page,state,prefs}=await fixture(t,{width,lang});
  await page.locator('#egress-form').waitFor();
  assert.equal(await page.inputValue(entries),'');
  assert.equal(await page.inputValue(manual),'192.168.10.0/24');
  assert.equal(state.reads,1);
  assert.equal(state.egress,1);
  assert.equal(state.plans.length,0);
  assert.equal(await page.locator('#main [data-exit],#main [name=advertise_exit]').count(),0);
  assert.match(await page.innerText('#egress-section'),/XKeen/);
  for(const theme of ['light','dark']){
   await page.evaluate(theme=>applyTheme(theme),theme);
   await fits(page);
  }
  await prepare(page);
  await review(page);
  assert.deepEqual(state.plans,[{action:'public_routes',params:{enabled:true,entries:['docs.example.org'],revision}}]);
  assert.match(await page.innerText('#confirm'),/1\.1\.1\.1\/32/);
  if(lang==='en')assert.doesNotMatch(await page.innerText('#main')+await page.innerText('#confirm'),/[а-яё]/i);
  await fits(page);
  await apply(page);
  await page.keyboard.press('Escape');
  assert.equal(state.applies.length,1);
  assert.equal(state.reads,2);
  assert.equal(await page.inputValue(entries),'docs.example.org');
  assert.equal(await page.inputValue(manual),'192.168.10.0/24');
  assert.ok(await page.isChecked(enabled));
  assert.ok(!await page.isChecked(accept));
  assert.deepEqual(prefs.AdvertiseRoutes,['0.0.0.0/0','::/0','192.168.10.0/24','1.1.1.1/32']);
  await page.click('#public-owned summary');
  assert.match(await page.innerText('#public-owned'),/1\.1\.1\.1\/32/);
  await page.uncheck(enabled);
  await page.click(submit);
  await review(page);
  assert.deepEqual(state.plans.at(-1),{action:'public_routes',params:{enabled:false,entries:['docs.example.org'],revision:'2'.repeat(64)}});
  await apply(page);
  assert.deepEqual(prefs.AdvertiseRoutes,['0.0.0.0/0','::/0','192.168.10.0/24']);
 });
}

test('accept routes changes only RouteAll, without touching SNAT or filters',async t=>{
 const {page,state}=await fixture(t);
 await page.check(accept);
 await page.click('#accept-routes-form [type=submit]');
 await review(page);
 assert.deepEqual(state.plans,[{action:'settings',params:{accept_routes:true}}]);
 await page.keyboard.press('Escape');
 await page.selectOption('#egress-form select','xkeen-rules');
 await page.click('#egress-form [type=submit]');
 await review(page);
 assert.deepEqual(state.plans.at(-1),{action:'egress',params:{target:'xkeen-rules'}});
 assert.equal(state.applies.length,0);
});
test('LAN dependency explains a blocked stop and links to access settings',async t=>{
 const {page,state}=await fixture(t,{overrides:{lan_required:true,accept:true}});
 assert.ok(await page.isChecked(accept));
 assert.ok(await page.isDisabled(accept));
 assert.equal(await page.getAttribute('#accept-lan a','href'),'#lan-access');
 assert.ok(await page.isVisible('#accept-lan'));
 assert.equal(state.plans.length,0);
});
test('manual IPv4 and IPv6 hosts get prefixes and managed route ownership is preserved',async t=>{
 const {page,state}=await fixture(t,{overrides:{enabled:true,entries:['dns.example.org'],owned:['1.1.1.1/32']}});
 assert.equal(await page.inputValue(manual),'192.168.10.0/24');
 await page.fill(manual,'192.168.10.0/24\n192.168.11.17\nfd02::8\nfd03::/64');
 await page.click('#routes-form [type=submit]');
 await review(page);
 assert.deepEqual(state.plans,[{action:'settings',params:{routes:['192.168.10.0/24','192.168.11.17/32','fd02::8/128','fd03::/64','1.1.1.1/32']}}]);
});
test('old panel and unavailable public API keep basic routes editable',async t=>{
 for(const options of [{version:'1.14.2'},{status:404},{status:503},{overrides:{entries:null}}]){
  const {page,state}=await fixture(t,options);
  assert.equal(await page.locator(form).count(),0);
  assert.ok(await page.isEnabled(manual));
  if(options.version)assert.equal(state.reads+state.egress,0);
  else assert.ok(await page.innerText('#public-error'));
  await page.check(accept);
  await page.click('#accept-routes-form [type=submit]');
  await review(page);
  assert.deepEqual(state.plans[0],{action:'settings',params:{accept_routes:true}});
 }
});
test('malformed public entries do not generate plans, canonical addresses deduplicate',async t=>{
 const {page,state}=await fixture(t);
 for(const value of ['','*.example.org','https://example.org','пример.рф','1.1.1.1/24','1.1.1.0/16','fd00::1','1.1.1.300',Array(33).fill('example.org').join('\n')]){
  await prepare(page,value);
  assert.ok(await page.innerText('#public-error'));
 }
 assert.equal(state.plans.length,0);
 await prepare(page,'1.1.1.1,1.1.1.1/32\n8.8.8.0/24\nSite.Example.Org.');
 await review(page);
 assert.deepEqual(state.plans[0].params.entries,['1.1.1.1/32','8.8.8.0/24','site.example.org']);
});
test('manual editor never restores drifted routes or silently drops unsaved edits',async t=>{
 const {page,state,view}=await fixture(t,{overrides:{pending:true,drift:true,degraded:true,enabled:true,entries:['srv.example.org'],owned:['1.1.1.1/32']}});
 assert.ok(await page.isDisabled('#routes-form [type=submit]'));
 assert.ok(await page.isVisible('#manual-protected'));
 assert.match(await page.innerText('#public-content'),/DNS/);
 await page.fill(manual,'10.0.0.1');
 view.pending=view.drift=false;
 await Promise.all([page.waitForResponse('**/api/public-routes'),page.click('#public-refresh')]);
 assert.equal(await page.inputValue(manual),'10.0.0.1');
 assert.equal(state.applies.length,0);
});
test('a late plan, a mismatched preview and stale revision cannot be applied',async t=>{
 const {page,state}=await fixture(t);
 let release;
 state.blockPlan=new Promise(resolve=>{release=resolve});
 await prepare(page);
 await page.fill(entries,'second.example.org');
 let cancelled=page.waitForResponse('**/api/actions/cancel');
 release();
 await cancelled;
 state.mismatch=true;
 cancelled=page.waitForResponse('**/api/actions/cancel');
 await page.click(submit);
 await cancelled;
 state.mismatch=false;
 state.stale=true;
 await page.click(submit);
 await page.waitForFunction(()=>document.querySelector('#public-error').textContent.includes('Refresh'));
 assert.equal(await page.locator('#confirm[open]').count(),0);
 assert.equal(state.applies.length,0);
 assert.equal(await page.inputValue(entries),'second.example.org');
});
test('loss of the apply response rereads published routes without a second write',async t=>{
 const {page,state}=await fixture(t);
 state.lost=true;
 await prepare(page);
 await review(page);
 await apply(page);
 assert.equal(state.applies.length,1);
 assert.equal(state.polls,0);
 assert.equal(await page.inputValue(entries),'docs.example.org');
});
test('a profile switch clears a pending preview and ignores late replies',async t=>{
 const {page,state}=await fixture(t);
 await prepare(page);
 await review(page);
 state.network='other';
 await page.evaluate(()=>refresh());
 assert.equal(await page.locator('#confirm[open]').count(),0);
 assert.equal(state.applies.length,0);
});
