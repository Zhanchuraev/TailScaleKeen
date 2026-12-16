// Synthetic Keenetic and Tailscale inventory. Every request stays in the fixture.
const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require('playwright');
const web=path.resolve(__dirname,'../web'),origin='http://site-routes.test';
const toggle='#site-routes-toggle',role='[data-site-view="connector"]',input='#site-form input';
const revision='1'.repeat(64),cloudRevision='b'.repeat(64);
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL})});
after(async()=>{await browser?.close()});

async function fixture(t,width=1280,lang='en',rulesAvailable=true){
 const page=await browser.newPage({viewport:{width,height:820}});
 page.setDefaultTimeout(5000);
 const errors=[],state={nativeReads:0,connectorReads:0,plans:[],applies:[],cancels:[],network:'self',polls:0};
 const view={revision,supported:true,exit_selected:true,ready:true,unsaved:false,tun:'OpkgTun8',other_groups:1,stats_known:true,
  rules:[{domain:'permanent.test',editable:true,ipv4:2,ipv6:1},{domain:'<img src=x>'+'x'.repeat(150),editable:false,ipv4:17,ipv6:3}]};
 const connector={revision:cloudRevision,enabled:false,available:true,cloud:true,tagged:true,online:true,forwarding:true,
  can_enable:true,can_disable:false,routes_known:true,truncated:true,
  domains:[{name:'*.example.org',routes:2},{name:'<img src=x>'+'y'.repeat(150),routes:1}]};
 const egress={current:{target:'system',label:'Как настроено в роутере'},choices:[
  {id:'system',label:'Как настроено в роутере',available:true},
  {id:'xkeen',label:'XKeen — весь TCP/UDP через прокси',available:true},
  {id:'xkeen-rules',kind:'xkeen-rules',label:'XKeen — по правилам роутера',available:rulesAvailable,ipv6:false},
  {id:'policy:Policy2',kind:'policy',label:'WAN <img src=x> '+'t'.repeat(80),available:true}
 ]};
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
   case '/api/session':return send({configured:true,authenticated:true,user:'fixture',csrf:'fixture',version:'1.17.0'});
   case '/api/dashboard':return send({
    panel_version:'1.17.0',config:{auth_source:'Local',tun:'opkgtun8',port:8092},system:{},devices:{},jobs:[],
    tailscale:{backend_state:'Running',online:true,version:'1.106.6',health:[],self:{ID:state.network},
     prefs:{ExitNodeID:'peer',ExitNodeAllowLANAccess:true},peers:[{ID:'peer',HostName:'Exit',ExitNodeOption:true,Online:true}]},
    exit_failover:{enabled:false,revision:'a',state:'off'}});
   case '/api/update-notices':return send({client:{status:'ok'},panel:{status:'ok'}});
   case '/api/egress':return send(egress);
   case '/api/site-routes':
    state.nativeReads++;
    if(state.delay)await state.delay;
    return send(view,state.status||200);
   case '/api/app-connector':state.connectorReads++;return send(connector);
   case '/api/device-egress':return send({clients:[],policies:[],revision});
   case '/api/actions/plan':{
    const body=req.postDataJSON();
    state.plans.push(body);
    if(state.waitForPlan)await state.waitForPlan;
    if(state.invalid)return send({error:'Укажите доменное имя без маски, адреса IP, порта и пути.'},400);
    if(state.stale)return send({error:'Профиль или настройки App Connector изменились. Обновите список.'},409);
    if(body.action==='egress'){
     const option=egress.choices.find(x=>x.id===body.params.target);
     return send({id:'review'+state.plans.length,commands:[],
      message:option.id==='xkeen-rules'?'XKeen выбирает маршрут для внешних адресов, доступных через этот роутер по Tailscale. Явные исключения XKeen идут через основной выход роутера. IPv6 блокируется. Настройки LAN и самого XKeen не меняются.':'WAN',
      changes:[{name:option.id==='xkeen-rules'?'Интернет клиентов Tailscale':'Интернет клиентов этого Exit node',before:egress.current.label,after:option.label}]});
    }
    if(body.action==='settings')return send({id:'review'+state.plans.length,commands:[],message:'Tailscale',changes:[]});
    const {enabled,operation,domain}=body.params,adding=['add','resume'].includes(operation),cloud=body.action==='app_connector';
    const paused=view.rules.find(x=>x.domain===domain)?.paused;
    const change=cloud?{name:'App Connector',before:!enabled,after:enabled}:
     {name:domain,before:operation==='add'?'—':paused?'Выкл.':view.tun,after:adding?view.tun:operation==='pause'?'Выкл.':'—'};
    if(state.mismatch)change.after='unexpected';
    return send({id:'review'+state.plans.length,commands:[],
     message:cloud?(enabled?'Включить роль App Connector? Другие клиенты смогут направлять трафик выбранных сайтов через этот роутер. Проверьте публичный IP, теги и правила сети.':
      'Отключить роль App Connector? Клиенты могут потерять доступ к сайтам. После отключения проверьте маршруты на контроллере.'):
      (adding?'Правило охватит домен и все поддомены в политике по умолчанию. Сайты с общим IP тоже могут сменить выход. При сбое доступ может пропасть.':'Сайт и его поддомены вернутся к обычной маршрутизации. Дождитесь обновления кэша DNS.'),
     changes:[change]});
   }
   case '/api/actions/cancel':state.cancels.push(req.postDataJSON());return send({});
   case '/api/actions/apply':{
    state.applies.push(req.postDataJSON());
    const {action,params}=state.plans.at(-1);
    if(action==='app_connector'){
     connector.enabled=params.enabled;
     connector.can_enable=!params.enabled;
     connector.can_disable=params.enabled;
     connector.revision='c'.repeat(64);
    }else if(action==='site_route'){
     if(params.operation==='add')view.rules.push({domain:params.domain,ipv4:0,ipv6:0,editable:true});
     else if(params.operation==='pause'||params.operation==='resume')view.rules.find(x=>x.domain===params.domain).paused=params.operation==='pause';
     else view.rules=view.rules.filter(r=>r.domain!==params.domain);
     view.revision=String(state.applies.length+1).repeat(64);
    }else if(action==='egress')egress.current={target:params.target,label:egress.choices.find(x=>x.id===params.target).label};
    if(state.lost)return r.abort('failed');
    return send({id:'job'});
   }
   case '/api/jobs/job':
    state.polls++;
    return send({state:state.running&&state.polls===1?'running':'done',label:'DNS',result:{saved:true}});
   default:errors.push(url.pathname);return send({},404);
  }
 });
 await page.goto(origin+'/?lang='+lang+'#exit');
 await page.locator(toggle).waitFor();
 return {page,state,view,connector};
}
async function loadTab(page,button=toggle){
 await page.click(button);
 await page.locator('#site-content[aria-busy=false]').waitFor({state:'attached'});
}
async function openRole(page){
 await loadTab(page);
 await loadTab(page,role);
}
async function review(page,domain=' News.Example.Org. '){
 await page.fill(input,domain);
 await page.press(input,'Enter');
 await page.locator('#confirm[open]').waitFor();
}
async function apply(page){
 await page.locator('#confirm-apply').evaluate(button=>{button.click();button.click()});
 await page.locator('#job-dialog[open]').waitFor();
}
async function fits(page){
 const overflow=await page.evaluate(()=>[document.documentElement.scrollWidth-innerWidth,
  ...[...document.querySelectorAll('#site-routes,#site-routes .serve-tabs,#site-routes li,#site-form,#egress-form,dialog[open]')].map(e=>e.scrollWidth-e.clientWidth)]);
 assert.ok(overflow.every(n=>n<2),JSON.stringify(overflow));
}

for(const [width,lang] of [[320,'ru'],[390,'en'],[1024,'en'],[1440,'ru']]){
 test('site settings search, keyboard review, cancel and two directions at '+width+' '+lang,async t=>{
  const {page,state}=await fixture(t,width,lang);
  assert.equal(state.nativeReads+state.connectorReads,0);
  await page.click('#settings-search-open');
  await page.fill('#settings-search-input',lang==='ru'?'маршруты сайтов':'app connector');
  await page.keyboard.press('Enter');
  assert.ok(await page.locator(toggle).evaluate(el=>document.activeElement===el));
  await page.keyboard.press('Space');
  await page.locator(input).waitFor();
  assert.equal(state.connectorReads,0);
  assert.equal(await page.locator('#site-content li').count(),2);
  assert.equal(await page.locator('#site-content img').count(),0);
  assert.equal(await page.locator('[data-remove-site]').count(),1);
  assert.match(await page.innerText('#site-content'),/IPv4 · 2/);
  assert.match(await page.innerText('#site-content'),lang==='en'?/all subdomains/:/все поддомены/);
  for(const theme of ['light','dark']){
   await page.evaluate(theme=>applyTheme(theme),theme);
   await fits(page);
  }
  await review(page);
  assert.deepEqual(state.plans,[{action:'site_route',params:{operation:'add',domain:'news.example.org',revision}}]);
  assert.match(await page.innerText('#confirm-changes'),/news\.example\.org/);
  assert.match(await page.innerText('#confirm-changes'),/OpkgTun8/);
  if(lang==='en')assert.doesNotMatch(await page.innerText('#confirm')+await page.innerText('#site-routes'),/[а-яё]/i);
  await fits(page);
  await Promise.all([page.waitForResponse('**/api/actions/cancel'),page.keyboard.press('Escape')]);
  assert.equal(state.applies.length,0);
  assert.equal(await page.inputValue(input),' News.Example.Org. ');
  await page.fill(input,'');
  await loadTab(page,role);
  assert.equal(state.connectorReads,1);
  assert.equal(state.nativeReads,1);
  await fits(page);
  await page.click('#site-role');
  await page.locator('#confirm[open]').waitFor();
  await fits(page);
  if(lang==='en')assert.doesNotMatch(await page.innerText('#confirm')+await page.innerText('#site-routes'),/[а-яё]/i);
  assert.deepEqual(state.plans[1],{action:'app_connector',params:{enabled:true,revision:cloudRevision}});
  await apply(page);
  await page.locator('#site-content li').first().waitFor();
  assert.match(await page.innerText('#site-content'),/\*\.example\.org/);
  assert.equal(await page.locator('#site-content img').count(),0);
  assert.equal(state.connectorReads,2);
  assert.equal(state.nativeReads,1);
  assert.deepEqual(state.applies,[{plan_id:'review2'}]);
  await page.keyboard.press('Escape');
  await fits(page);
 });
}

test('invalid input, duplicate, wildcard, or URL cannot schedule a domain',async t=>{
 const {page,state}=await fixture(t);
 await loadTab(page);
 for(const value of ['*.example.org','https://example.org','л.рф','a.K','192.0.2.1','a..b','site:80','site.org..','x'.repeat(64)+'.test','permanent.test.']){
  await page.fill(input,value);
  await page.press(input,'Enter');
  assert.equal(await page.getAttribute(input,'aria-invalid'),'true');
  assert.ok(await page.innerText('#site-invalid'));
  assert.ok(await page.locator('[data-remove-site]').isDisabled());
 }
 assert.equal(state.plans.length,0);
 await review(page,'xn--e1afmkfd.xn--p1ai');
 await apply(page);
 await page.locator('li bdi').filter({hasText:'xn--e1afmkfd'}).waitFor();
 assert.equal(state.nativeReads,2);
 assert.equal(state.applies.length,1);
 assert.equal(await page.inputValue(input),'');
});

test('read-only, unsupported, unsaved, limit, missing exit, native deletion with unknown statistics',async t=>{
 const {page,state,view}=await fixture(t);
 view.unsaved=true;
 await loadTab(page);
 const count=()=>page.locator(input+',[data-remove-site]').count();
 assert.equal(await count(),0);
 view.unsaved=false;
 view.supported=false;
 await loadTab(page,'#site-refresh');
 assert.equal(await count(),0);
 view.supported=true;
 view.rules.push(...Array(30).fill(view.rules[1]));
 await loadTab(page,'#site-refresh');
 assert.equal(await count(),1);
 view.rules.length=2;
 view.ready=false;
 view.exit_selected=false;
 view.stats_known=false;
 await loadTab(page,'#site-refresh');
 assert.doesNotMatch(await page.innerText('#site-content'),/IPv4|IPv6/);
 assert.equal(await count(),1);
 await page.click('[data-remove-site]');
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans[0],{action:'site_route',params:{operation:'remove',domain:'permanent.test',revision}});
 await apply(page);
 await page.waitForFunction(()=>document.querySelectorAll('#site-content li').length===1);
 assert.doesNotMatch(await page.innerText('#site-content'),/permanent/);
 assert.equal(state.nativeReads,5);
});

test('connector requirements, unconfirmed controller, unknown routes, voluntary disable',async t=>{
 const {page,state,connector}=await fixture(t);
 connector.available=false;
 await openRole(page);
 for(const key of ['available','tagged','online','forwarding','can_enable','cloud']){
  connector[key]=false;
  await loadTab(page,'#site-refresh');
  assert.equal(await page.locator('#site-role').count(),0);
  connector[key]=true;
 }
 Object.assign(connector,{enabled:true,cloud:false,can_enable:false,can_disable:true,routes_known:false});
 await loadTab(page,'#site-refresh');
 assert.equal(await page.locator('#site-content li').count(),0);
 assert.match(await page.innerText('#site-content'),/unconfirmed/);
 await page.click('#site-role');
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans[0],{action:'app_connector',params:{enabled:false,revision:cloudRevision}});
 await apply(page);
 await page.waitForFunction(()=>document.querySelector('#site-content .status-badge')?.textContent==='Off');
 assert.equal(await page.locator('#site-role').count(),0);
});

test('malformed reads and old panel leave the independent connector available',async t=>{
 const {page,state,view}=await fixture(t);
 view.rules=null;
 await loadTab(page);
 assert.ok(await page.innerText('#site-error'));
 assert.equal(await page.locator(input).count(),0);
 state.status=404;
 await loadTab(page,'#site-refresh');
 assert.match(await page.innerText('#site-error'),/Update the panel/);
 await loadTab(page,role);
 assert.ok(await page.locator('#site-role').isEnabled());
 assert.equal(await page.innerText('#site-error'),'');
});

test('slow response cannot replace the other tab or persist across network changes',async t=>{
 const {page,state}=await fixture(t);
 let release;
 state.delay=new Promise(resolve=>{release=resolve});
 const pending=page.waitForResponse('**/api/site-routes');
 await page.click(toggle);
 await loadTab(page,role);
 release();
 await pending;
 assert.equal(await page.locator(input).count(),0);
 assert.ok(await page.locator('#site-role').isEnabled());
 await page.click('#site-role');
 await page.locator('#confirm[open]').waitFor();
 state.network='second';
 await page.evaluate(()=>refresh());
 assert.equal(await page.locator('#confirm[open]').count(),0);
 assert.equal(await page.locator('#site-role').count(),0);
 assert.equal(state.applies.length,0);
});

test('mismatched review and stale connector state reload safely without applying',async t=>{
 const {page,state}=await fixture(t);
 await openRole(page);
 for(const key of ['mismatch','stale']){
  state[key]=true;
  const refreshed=page.waitForResponse('**/api/app-connector');
  await page.click('#site-role');
  await refreshed;
  state[key]=false;
  assert.equal(await page.locator('#confirm[open]').count(),0);
 }
 assert.equal(state.applies.length,0);
 assert.equal(state.cancels.length,1);
});

test('typing while a review loads cancels it and preserves the draft',async t=>{
 const {page,state}=await fixture(t);
 await loadTab(page);
 let release;
 state.waitForPlan=new Promise(resolve=>{release=resolve});
 await page.fill(input,'news.test');
 await page.press(input,'Enter');
 await page.fill(input,'newest.test');
 const cancelled=page.waitForResponse('**/api/actions/cancel');
 release();
 await cancelled;
 assert.equal(state.applies.length,0);
 assert.equal(await page.inputValue(input),'newest.test');
 await page.click(role); // default browser prompt handler declines draft loss
 assert.equal(await page.inputValue(input),'newest.test');
 await page.click('#device-egress-toggle');
 assert.equal(await page.inputValue(input),'newest.test');
});

test('lost apply response triggers only a read, not a second write',async t=>{
 const {page,state}=await fixture(t);
 await openRole(page);
 state.lost=true;
 await page.click('#site-role');
 await page.locator('#confirm[open]').waitFor();
 const refreshed=page.waitForResponse('**/api/app-connector');
 await page.click('#confirm-apply');
 await refreshed;
 await page.locator('#site-content li').first().waitFor();
 assert.equal(state.applies.length,1);
 assert.equal(state.polls,0);
});

test('a rejected domain stays editable, a submitted rule is reloaded even if the job is closed',async t=>{
 const {page,state}=await fixture(t);
 await loadTab(page);
 state.invalid=true;
 await page.fill(input,'wrong.example');
 await page.press(input,'Enter');
 await page.locator('#site-invalid').waitFor();
 assert.match(await page.innerText('#site-invalid'),/domain name/);
 assert.equal(await page.inputValue(input),'wrong.example');
 assert.equal(state.nativeReads,1);
 state.invalid=false;
 state.running=true;
 await review(page);
 await apply(page);
 await page.keyboard.press('Escape');
 await page.locator('#site-content li bdi').filter({hasText:'news.example.org'}).waitFor();
 assert.equal(state.nativeReads,2);
 assert.equal(state.applies.length,1);
 assert.equal(state.polls,2);
});

test('pause, resume and remove are confirmed against the exact route state',async t=>{
 const {page,state,view}=await fixture(t,320);
 await loadTab(page);
 for(const [operation,before,after] of [['pause','OpkgTun8','Off'],['resume','Off','OpkgTun8'],['pause','OpkgTun8','Off'],['remove','Off','—']]){
  const selector=operation==='remove'?'[data-remove-site]':'[data-toggle-site]';
  if(operation!=='remove')assert.equal(await page.innerText(selector),operation==='pause'?'Pause':'Resume');
  await fits(page);
  await page.click(selector);
  await page.locator('#confirm[open]').waitFor();
  assert.equal(await page.innerText('#confirm-changes .before'),before);
  assert.equal(await page.innerText('#confirm-changes .after'),'→ '+after);
  assert.deepEqual(state.plans.at(-1),{action:'site_route',params:{operation,domain:'permanent.test',revision:view.revision}});
  assert.equal(state.applies.length,state.plans.length-1);
  const loaded=page.waitForResponse('**/api/site-routes');
  await apply(page);
  await loaded;
  await page.locator('#site-content[aria-busy=false]').waitFor({state:'attached'});
  await page.keyboard.press('Escape');
  if(operation==='pause'){
   assert.match(await page.innerText('#site-content li:first-child'),/Paused/);
   assert.doesNotMatch(await page.innerText('#site-content li:first-child'),/IPv4/);
  }
 }
 assert.equal(state.applies.length,4);
 assert.equal(state.nativeReads,5);
 assert.equal(state.connectorReads,0);
});

test('a paused domain can be removed without an exit, but cannot resume until ready',async t=>{
 const {page,state,view}=await fixture(t,390,'ru');
 view.ready=false;
 view.exit_selected=false;
 view.rules[0].paused=true;
 await loadTab(page);
 assert.match(await page.innerText('#site-content'),/На паузе/);
 assert.equal(await page.locator('[data-toggle-site]').count(),0);
 assert.ok(await page.locator('[data-remove-site]').isEnabled());
 view.ready=true;
 view.exit_selected=true;
 view.rules.push(...Array(30).fill(view.rules[1]));
 await loadTab(page,'#site-refresh');
 assert.equal(await page.innerText('[data-toggle-site]'),'Возобновить');
 assert.equal(await page.locator(input).count(),0);
 state.mismatch=true;
 const cancelled=page.waitForResponse('**/api/actions/cancel');
 await page.click('[data-toggle-site]');
 await cancelled;
 assert.equal(state.applies.length,0);
 assert.equal(await page.locator('#confirm[open]').count(),0);
});

test('XKeen rules are separate from full proxy and advertising. No implicit settings writes',async t=>{
 const {page,state}=await fixture(t,390);
 const select=page.locator('#egress-form select');
 const announce=page.locator('#advertise-form input');
 await select.selectOption('xkeen-rules');
 assert.equal(await page.locator('#egress-form img').count(),0);
 assert.ok(!(await announce.isChecked()));
 assert.match(await page.innerText('#exit-provider-note'),/Explicit XKeen exceptions/);
 assert.match(await page.innerText('#exit-provider-note'),/IPv6 is blocked/);
 assert.doesNotMatch(await page.innerText('#egress-section'),/[а-яё]/i);
 await fits(page);
 await page.click('#egress-form [type=submit]');
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'egress',params:{target:'xkeen-rules'}}]);
 assert.match(await page.innerText('#confirm'),/follow router rules/);
 assert.doesNotMatch(await page.innerText('#confirm'),/[а-яё]/i);
 const loaded=page.waitForResponse('**/api/egress');
 await apply(page);
 await loaded;
 await page.keyboard.press('Escape');
 assert.equal(await select.inputValue(),'xkeen-rules');
 assert.ok(!(await announce.isChecked()));
 assert.equal(state.applies.length,1);
 await announce.check();
 await page.click('#advertise-form [type=submit]');
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans.at(-1),{action:'settings',params:{advertise_exit:true}});
 assert.equal(state.applies.length,1);
});

test('unsupported XKeen rules are disabled and existing policies remain usable',async t=>{
 const {page,state}=await fixture(t,1024,'ru',false);
 await page.locator('#egress-form').waitFor();
 assert.ok(await page.locator('#egress-form option[value=xkeen-rules]').isDisabled());
 await page.selectOption('#egress-form select','policy:Policy2');
 await page.click('#egress-form [type=submit]');
 await page.locator('#confirm[open]').waitFor();
 assert.equal(await page.locator('#confirm img').count(),0);
 assert.deepEqual(state.plans,[{action:'egress',params:{target:'policy:Policy2'}}]);
 assert.equal(state.applies.length,0);
});
