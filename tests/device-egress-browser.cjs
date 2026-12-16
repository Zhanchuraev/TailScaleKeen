// Synthetic Keenetic and Tailscale inventory. Every request stays in the fixture.
const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require('playwright');
const web=path.resolve(__dirname,'../web'),origin='http://device-egress.test';
const toggle='#device-egress-toggle',list='#device-egress-list',form='#device-egress-form';
const mac='02:00:00:00:00:ab',name='Laptop <img src=x> '+'a'.repeat(65);
const exit={id:'Policy0',name:'Travel <img src=x> '+'n'.repeat(56),exit:true,ready:true};
const wan={id:'Policy1',name:'Home WAN',exit:false,ready:true};
const revision='1'.repeat(64),inherit='По политике сегмента';
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL})});
after(async()=>{await browser?.close()});

async function fixture(t,width=1280,lang='en'){
 const page=await browser.newPage({viewport:{width,height:820}});
 page.setDefaultTimeout(5000);
 const errors=[],state={reads:0,plans:[],applies:[],cancels:[],network:'self',polls:0};
 const client={mac,name,ip:'192.0.2.10',segment:'Home',online:true,blocked:false,policy_id:''};
 const view={revision,unsaved:false,tun:'OpkgTun8',exit_selected:true,clients:[
  client,{...client,mac:'02:00:00:00:00:02',name:'Tablet',online:false,ip:'',policy_id:wan.id},
  {...client,mac:'02:00:00:00:00:03',name:'Guest',ip:'192.0.2.30',blocked:true}
 ],policies:[{...exit},{...wan},{...wan,id:'Policy2',name:'Inactive',ready:false},{...exit,id:'Policy3',name:'Mixed',ready:false}]};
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
   case '/api/session':return send({configured:true,authenticated:true,user:'fixture',csrf:'fixture',version:'1.16.0'});
   case '/api/dashboard':return send({
    panel_version:'1.16.0',config:{auth_source:'Local',tun:'opkgtun8',port:8092},system:{},devices:{},jobs:[],
    tailscale:{backend_state:'Running',online:true,version:'1.106.6',health:[],self:{ID:state.network},
     prefs:{ExitNodeID:'peer',ExitNodeAllowLANAccess:true},peers:[{ID:'peer',HostName:'Exit',ExitNodeOption:true,Online:true}]},
    exit_failover:{enabled:false,revision:'a',state:'off'}});
   case '/api/update-notices':return send({client:{status:'ok'},panel:{status:'ok'}});
   case '/api/egress':return send({choices:[],current:{target:'system',label:'System'}});
   case '/api/device-egress':state.reads++;return send(view);
   case '/api/actions/plan':{
    const body=req.postDataJSON();
    state.plans.push(body);
    if(state.stale)return send({error:'Список клиентов или политики изменились. Обновите список.'},409);
    const policy=id=>view.policies.find(p=>p.id===id)?.name||inherit;
    return send({id:'review'+state.plans.length,commands:[],
     message:'Изменится политика одного устройства. Интернет на нём может прерваться. Если отключить Exit Node, прежняя политика сама не вернётся.',
     changes:[{name:state.mismatch?'02:00:00:00:00:ff':mac,before:policy(client.policy_id),after:policy(body.params.policy_id)}]});
   }
   case '/api/actions/cancel':state.cancels.push(req.postDataJSON());return send({});
   case '/api/actions/apply':
    state.applies.push(req.postDataJSON());
    client.policy_id=state.plans.at(-1).params.policy_id;
    view.revision='2'.repeat(64);
    if(state.lost)return r.abort('failed');
    return send({id:'job'});
   case '/api/jobs/job':
    state.polls++;
    if(state.restart)return send({},503);
    return send({state:state.running&&state.polls===1?'running':'done',label:'Выход для устройств',result:{saved:true}});
   default:errors.push(url.pathname);return send({},404);
  }
 });
 await page.goto(origin+'/?lang='+lang+'#exit');
 await page.locator(toggle).waitFor();
 return {page,state,view,client};
}
async function open(page){
 await page.click(toggle);
 await page.locator(list+'[aria-busy=false]').waitFor({state:'attached'});
}
async function edit(page){
 await page.locator(list+' [data-egress-client="0"]').click();
 const select=page.locator(form+' select');
 assert.ok(await select.evaluate(el=>el===document.activeElement));
 assert.ok(await page.locator(form+' [type=submit]').isDisabled());
 return select;
}
async function review(page,target){
 const select=await edit(page);
 await select.selectOption({value:target});
 await page.click(form+' [type=submit]');
 await page.locator('#confirm[open]').waitFor();
}
async function applied(page){
 await page.locator('#confirm-apply').evaluate(button=>{button.click();button.click()});
 await page.locator('#job-dialog[open]').waitFor();
}
async function fits(page){
 const overflow=await page.evaluate(()=>[document.documentElement.scrollWidth-innerWidth,
  ...[...document.querySelectorAll('#device-egress,#device-egress-list li,#device-egress-form,dialog[open]')].map(e=>e.scrollWidth-e.clientWidth)]);
 assert.ok(overflow.every(n=>n<2),JSON.stringify(overflow));
}

for(const [width,lang] of [[320,'ru'],[390,'en'],[1024,'en'],[1440,'ru']]){
 test('local device and settings search, keyboard review and cancel at '+width+' '+lang,async t=>{
  const {page,state}=await fixture(t,width,lang);
  assert.equal(state.reads,0);
  await page.click('#settings-search-open');
  await page.fill('#settings-search-input',lang==='ru'?'выход для устройств':'exit node for lan devices');
  await page.keyboard.press('Enter');
  assert.ok(await page.locator(toggle).evaluate(el=>document.activeElement===el));
  await page.keyboard.press('Space');
  await page.locator(list+'[aria-busy=false]').waitFor();
  assert.equal(await page.locator(list+' li').count(),3);
  assert.equal(await page.locator(list+' img').count(),0);
  assert.equal(await page.locator(list+' button').count(),2);
  assert.ok((await page.innerText(list)).includes(wan.name));
  const search=page.locator('#device-egress-search');
  await search.fill('private-search');
  assert.equal(await page.locator(list+' button').count(),0);
  for(const term of ['LaPToP','192.0.2.10','02-00-00-00-00-AB']){
   await search.fill(term);
   assert.equal(await page.locator(list+' li').count(),1);
   assert.ok((await page.innerText(list)).includes(name));
  }
  assert.equal(state.reads,1);
  const select=await edit(page);
  assert.equal(await select.locator('option:enabled').count(),1);
  await select.selectOption(exit.id);
  for(const theme of ['light','dark']){
   await page.evaluate(theme=>applyTheme(theme),theme);
   await fits(page);
  }
  await page.click(form+' [type=submit]');
  await page.locator('#confirm[open]').waitFor();
  await fits(page);
  assert.equal(await page.locator('#confirm img').count(),0);
  assert.ok((await page.innerText('#confirm-changes')).includes(mac));
  assert.equal(await page.innerText('#confirm-changes .before'),lang==='en'?'Use segment policy':inherit);
  assert.ok((await page.innerText('#confirm-changes .after')).includes(exit.name));
  if(lang==='en')assert.doesNotMatch(await page.innerText('#confirm')+await page.innerText('#device-egress'),/[а-яё]/i);
  assert.deepEqual(state.plans,[{action:'device_egress',params:{mac,policy_id:exit.id,revision}}]);
  await Promise.all([page.waitForResponse(origin+'/api/actions/cancel'),page.keyboard.press('Escape')]);
  assert.deepEqual(state.cancels,[{plan_id:'review1'}]);
  assert.deepEqual(state.applies,[]);
 });
}

test('one apply survives early job close and rereads the new policy and revision',async t=>{
 const {page,state}=await fixture(t);
 state.running=true;
 await open(page);
 await page.fill('#device-egress-search','laptop');
 await review(page,exit.id);
 await Promise.all([page.waitForResponse(origin+'/api/jobs/job'),applied(page)]);
 await page.click('#job-close');
 await page.locator(list+' .pill').waitFor();
 assert.equal(state.reads,2);
 assert.deepEqual(state.applies,[{plan_id:'review1'}]);
 assert.equal(await page.inputValue('#device-egress-search'),'laptop');
 await page.reload();
 await open(page);
 assert.ok((await page.innerText(list)).includes(exit.name));
 await review(page,wan.id);
 assert.deepEqual(state.plans[1].params,{mac,policy_id:wan.id,revision:'2'.repeat(64)});
 await applied(page);
 await page.locator('#job-dialog .good').waitFor();
 await page.click('#job-close');
 await page.locator(list+'[aria-busy=false]').waitFor();
 assert.equal(await page.locator(list+' .pill').count(),0);
 assert.deepEqual(state.applies,[{plan_id:'review1'},{plan_id:'review2'}]);
});

test('blocked LAN and offline exit allow restoring the segment or an available WAN policy only',async t=>{
 const {page,view,client,state}=await fixture(t);
 view.exit_selected=false;
 client.blocked=true;
 client.policy_id=exit.id;
 await open(page);
 assert.match(await page.innerText('#device-egress-info'),/external exit node/);
 assert.equal(await page.locator(list+' button').count(),1);
 const select=await edit(page);
 assert.deepEqual(await select.locator('option:enabled').evaluateAll(all=>all.map(o=>o.value)),['',wan.id]);
 await select.selectOption({value:''});
 await page.click(form+' [type=submit]');
 await page.locator('#confirm[open]').waitFor();
 assert.match(await page.innerText('#confirm-changes .after'),/Use segment policy/);
 assert.equal(state.plans[0].params.policy_id,'');
 await applied(page);
 await page.locator('#job-dialog .good').waitFor();
 await page.click('#job-close');
 await page.locator(list+'[aria-busy=false]').waitFor();
 assert.equal(await page.locator(list+' button').count(),0);
});

test('unsaved, missing policy, unavailable route and empty client list are read-only',async t=>{
 const {page,state,view}=await fixture(t);
 view.unsaved=true;
 await open(page);
 const refresh=async pattern=>{
  await page.click('#device-egress-refresh');
  await page.locator(list+'[aria-busy=false]').waitFor({state:'attached'});
  assert.match(await page.innerText('#device-egress-info'),pattern);
  assert.equal(await page.locator(list+' button').count(),0);
 };
 assert.match(await page.innerText('#device-egress-info'),/unsaved/);
 assert.equal(await page.locator(list+' button').count(),0);
 view.unsaved=false;
 view.policies[0].ready=false;
 await refresh(/IPv4/);
 view.policies=[];
 await refresh(/Connection priorities.*OpkgTun8/);
 view.clients=[];
 await refresh(/Register devices/);
 assert.deepEqual(state.plans,[]);
});

for(const mode of ['lost','restart','stale']){
 test('re-read after '+mode+' without retrying the write',async t=>{
  const {page,state}=await fixture(t);
  state[mode]=true;
  await open(page);
  if(mode==='stale'){
   await (await edit(page)).selectOption(exit.id);
   await page.click(form+' [type=submit]');
   await page.locator('.toast.bad').waitFor();
   assert.match(await page.innerText('.toast.bad'),/Refresh the list/);
   assert.equal(state.applies.length,0);
  }else{
   await review(page,exit.id);
   await page.click('#confirm-apply');
   const dialog=mode==='lost'?'#confirm':'#job-dialog';
   await page.locator(dialog+'[open]').waitFor();
   await page.locator(list+' .pill').waitFor();
   assert.ok(await page.locator('#confirm-apply').isHidden());
   assert.equal(state.applies.length,1);
  }
  assert.equal(state.reads,2);
  assert.equal(state.plans.length,1);
 });
}

test('unsupported, malformed and timed-out reads permit a safe manual refresh',async t=>{
 const {page,state}=await fixture(t);
 const url=origin+'/api/device-egress';
 await page.route(url,r=>r.fulfill({status:404,json:{}}),{times:1});
 await open(page);
 assert.match(await page.innerText('#device-egress-error'),/does not support/);
 await page.route(url,r=>r.fulfill({json:{}}),{times:1});
 await page.click('#device-egress-refresh');
 await page.locator(list+'[aria-busy=false]').waitFor({state:'attached'});
 assert.ok(await page.innerText('#device-egress-error'));
 await page.evaluate(()=>{
  const original=window.fetch;
  window.fetch=(url,options)=>{
   if(url!=='/api/device-egress')return original(url,options);
   window.fetch=original;
   return Promise.reject(new DOMException('timeout','TimeoutError'));
  };
 });
 await page.click('#device-egress-refresh');
 assert.match(await page.innerText('#device-egress-error'),/time/i);
 assert.equal(await page.locator(list+' button').count(),0);
 await page.click('#device-egress-refresh');
 await page.locator(list+' li').first().waitFor();
 assert.equal(await page.innerText('#device-egress-error'),'');
 assert.equal(state.plans.length,0);
});

test('a late read from a previous profile is discarded',async t=>{
 const {page,state,view}=await fixture(t);
 let release;
 const pending=new Promise(resolve=>{release=resolve});
 await page.route(origin+'/api/device-egress',r=>release(r),{times:1});
 await page.click(toggle);
 const old=await pending;
 state.network='another';
 await page.evaluate(()=>refresh());
 assert.equal(await page.getAttribute(toggle,'aria-expanded'),'false');
 await open(page);
 const reply=page.waitForResponse(origin+'/api/device-egress');
 await old.fulfill({json:{...view,clients:[]}});
 await (await reply).finished();
 assert.equal(await page.locator(list+' li').count(),3);
 assert.deepEqual(state.plans,[]);
});

test('a different MAC in the preview cannot be confirmed',async t=>{
 const {page,state}=await fixture(t);
 state.mismatch=true;
 await open(page);
 await (await edit(page)).selectOption(exit.id);
 await Promise.all([page.waitForResponse(origin+'/api/actions/cancel'),page.click(form+' [type=submit]')]);
 await page.locator('.toast.bad').waitFor();
 assert.deepEqual(state.cancels,[{plan_id:'review1'}]);
 assert.ok(await page.locator('#confirm').isHidden());
 assert.deepEqual(state.applies,[]);
});
