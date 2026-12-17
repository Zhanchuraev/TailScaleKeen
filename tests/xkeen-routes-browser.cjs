// Real browser, synthetic dashboard. No access to a router, Xray or external DNS.
const {test,before,after}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require('playwright');
const web=path.resolve(__dirname,'../web'),origin='http://xkeen.test';
const revision='1'.repeat(64),version='1.17.1';
const first='192.0.2.7 02:00:00:00:00:07',second='192.0.2.8 02:00:00:00:00:08';
const peer={ID:'phone',HostName:'Phone <demo>',Online:true,TailscaleIPs:['100.64.5.32'],PrimaryRoutes:['1.1.1.1/32','0.0.0.0/0','::/0']};
const backup={ID:'spare',HostName:'Spare',Online:false,TailscaleIPs:['100.64.5.45']};
const enabled='#public-routes-form [name=enabled]',xkeen='[name=xkeen]',auto='[name=xkeen_auto]';
const manual='#public-routes-form [name=entries]',submit='#public-routes-form [type=submit]';
const sharing='#public-routes-form [name=sharing]',mode='#public-routes-form [name=source]';
const toReceive='#xkeen-to-receive',toShare='#xkeen-to-share',services='#xkeen-catalog>summary',custom='#manual-list>summary';
const compact='#service-options [name=compact]';
const receive='[data-lan-xkeen]',saveLAN='#lan-access-form [type=submit]';
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL})});
after(async()=>{await browser?.close()});

async function fixture(t,{width=1024,lang='en',route='xkeen',policy={},settings={},source={},support=true,sites=false,grants}={}){
 const page=await browser.newPage({viewport:{width,height:820}});
 const errors=[],state={plans:[],applies:[],cancels:[]};
 page.setDefaultTimeout(6500);
 page.on('pageerror',err=>errors.push(err.message));
 t.after(async()=>{await page.context().close();assert.deepEqual(errors,[])});
 const lan={mode:'selected',devices:[first],bridges:['br0'],device_bridges:{[first]:'br0'},device_modes:{[first]:'manual'},
  grants:{[first]:[]},subnets:[],...policy};
 const input={available:true,ready:true,rules:5,skipped:3,apex:1,entries:['1.1.1.1/32','docs.example.org'],...source};
 const view={revision,enabled:false,entries:[],owned:[],accept:true,lan_required:false,drift:false,degraded:false,pending:false,
  ...support?{xkeen:false,xkeen_auto:false,xkeen_saved:[],xkeen_import:input}:{},...settings};
 function serviceEntries(p){
  if(!p.enabled&&JSON.stringify(p.services)===JSON.stringify(view.services))return view.service_entries;
  return [...new Set(view.catalog.filter(s=>p.services.includes(s.id)).flatMap(s=>s.entries))].sort();
 }
 const dashboard={panel_version:version,config:{auth_source:'Local',tun:'opkgtun8',port:8092},devices:{},jobs:[],system:{},
  lan_access:lan,lan_access_revision:'lan-1',xkeen_sites:sites,xkeen_lan:support,xkeen_grants:grants,tailscale:{online:true,backend_state:'Running',version:'1.106.6',
  health:[],self:{ID:'router'},prefs:{AdvertiseRoutes:['192.168.10.0/24'],RouteAll:true,ExitNodeID:''},peers:[peer,backup]}};
 await page.route('**/*',async r=>{
  const req=r.request(),url=new URL(req.url()),send=(json,status=200)=>r.fulfill({json,status});
  if(url.origin!==origin){errors.push(url.origin);return r.abort()}
  if(url.pathname==='/')return r.fulfill({path:path.join(web,'index.html')});
  if(url.pathname.startsWith('/static/'))return r.fulfill({path:path.join(web,url.pathname.slice(8))});
  if(url.pathname.startsWith('/api/actions/')||url.pathname==='/api/xkeen-sites'&&req.method()==='POST'){
   assert.equal(req.method(),'POST');
   assert.equal(req.headers()['x-csrf-token'],'fixture');
  }else assert.equal(req.method(),'GET');
  switch(url.pathname){
   case '/api/session':return send({configured:true,authenticated:true,user:'fixture',csrf:'fixture',version});
   case '/api/dashboard':return send(dashboard);
   case '/api/update-notices':return send({client:{status:'ok'},panel:{status:'ok'}});
   case '/api/lan-devices':return send([first,second].map((row,i)=>({ip:row.split(' ')[0],mac:row.split(' ')[1],bridge:'br0',name:'Laptop '+i})));
   case '/api/lan-segments':return send([{id:'br0',name:'LAN',networks:['192.0.2.0/24']}]);
   case '/api/egress':return send({current:{target:'xkeen-rules',label:'XKeen — по правилам роутера'},
    choices:[{id:'xkeen-rules',label:'XKeen — по правилам роутера',kind:'xkeen-rules',available:true}]});
   case '/api/router-clients':return send([{name:'LAN',ip:'192.168.10.2',mac:'02:00:00:00:00:07',registered:true,online:true}]);
   case '/api/xkeen-sites':{
    if(req.method()==='POST')state.sites=req.postDataJSON();
    const current=state.sites?.mode!=='off'&&state.sites;
    return send({revision,enabled:!!current,approved:true,active:true,prefix:'10.253.240.0/20',...current,
      peers:[{name:'Phone <img>',id:peer.ID,ip:peer.TailscaleIPs[0],online:true}]});
   }
   case '/api/public-routes':
    if(state.waitForRoutes)await state.waitForRoutes;
    return send(view);
   case '/api/actions/plan':{
    const body=req.postDataJSON(),p=body.params;
    state.plans.push(body);
    const response={id:'review'+state.plans.length,commands:[],message:'OK',changes:[]};
    if(body.action==='public_routes'){
     response.changes=[
      {name:'Раздавать маршруты',before:view.enabled,after:p.enabled},
      {name:'Список адресов и доменов',before:view.entries,after:p.entries},
      {name:'Объявляемые подсети',before:[],after:p.xkeen?['1.1.1.1/32']:[]}];
     if(support&&!state.truncated)response.changes.push(
      {name:'Раздавать маршруты XKeen',before:view.xkeen,after:p.xkeen},
      {name:'Обновлять из XKeen автоматически',before:view.xkeen_auto,after:state.wrongAuto?!p.xkeen_auto:p.xkeen_auto},
      {name:'Адреса из XKeen',before:view.xkeen_saved,after:state.wrongImport?['wrong.example.org']:p.xkeen?input.entries:[]});
     if(view.catalog){
      if(p.enabled)response.changes[2].after=['1.1.1.1/32','9.9.9.9/32'];
      response.changes.push(
       {name:'Сервисы XKeen',before:view.services,after:p.services},
       {name:'Адреса выбранных сервисов',before:view.service_entries,after:serviceEntries(p)},
       {name:'Исключения из раздачи',before:view.exclusions,after:p.exclusions},
       {name:'Лимит внешних маршрутов',before:view.limit,after:p.limit});
      if(Object.hasOwn(view,'compact'))response.changes.push({name:'Объединять соседние адреса',before:view.compact,after:p.compact});
      if(state.badField)response.changes[state.badField].after=null;
      if(state.short)response.changes.pop();
     }
    }else if(body.action==='lan_access'){
     response.changes=[{name:'Маршруты XKeen · '+first,before:'Как в режиме доступа',after:'Не принимать'}];
    }else errors.push(body.action);
    return send(response);
   }
   case '/api/actions/cancel':state.cancels.push(req.postDataJSON());return send({});
   case '/api/actions/apply':{
    state.applies.push(req.postDataJSON());
    const p=state.plans.at(-1).params;
    if(view.catalog)view.service_entries=serviceEntries(p);
    Object.assign(view,p,{revision:'2'.repeat(64),xkeen_saved:p.xkeen?input.entries:[]});
    return send({id:'job'});
   }
   case '/api/jobs/job':return send({state:'done',label:'Раздавать маршруты',result:{saved:true}});
   default:errors.push(url.pathname);return send({},404);
  }
 });
 await page.goto(origin+'/?lang='+lang+'#'+route);
 await page.locator(route==='lan-access'?'#lan-access-form':'#public-content[aria-busy=false]').waitFor({state:'attached'});
 async function preview(selector){
  await page.click(selector);
  await page.locator('#confirm[open]').waitFor();
  return state.plans.at(-1).params;
 }
 return {page,state,input,view,dashboard,preview};
}
async function fits(page){
 const overflow=await page.evaluate(()=>[document.documentElement.scrollWidth-innerWidth,
  ...[...document.querySelectorAll('#public-xkeen,.xkeen-choices,.lan-xkeen,#route-directions,#public-content,#service-list,.service-items,.public-options,dialog[open]')].map(e=>e.scrollWidth-e.clientWidth)]);
 assert.ok(overflow.every(n=>n<2),JSON.stringify(overflow));
}

for(const [width,lang] of [[320,'ru'],[390,'en'],[1280,'ru']]){
 test('XKeen works independently of the manual list and Exit Node '+width,async t=>{
  const {page,state,preview}=await fixture(t,{width,lang,settings:{entries:['saved.example.org']}});
  assert.ok(await page.isDisabled(auto));
  await page.check(xkeen);
  await page.check(auto);
  assert.ok(!await page.isChecked(enabled));
  await page.click('#xkeen-preview summary');
  assert.match(await page.innerText('#xkeen-preview'),/docs\.example\.org/);
  assert.match(await page.innerText('#public-xkeen'),/domain:/);
  assert.match(await page.innerText('#public-xkeen'),/· 5.*· 3.*· 1/s);
  for(const theme of ['light','dark']){
   await page.evaluate(theme=>applyTheme(theme),theme);
   await fits(page);
  }
  assert.deepEqual(await preview(submit),{enabled:false,entries:['saved.example.org'],revision,xkeen:true,xkeen_auto:true});
  assert.equal(state.applies.length,0);
  assert.match(await page.innerText('#confirm'),/docs\.example\.org/);
  if(lang==='en')assert.doesNotMatch(await page.innerText('#main')+await page.innerText('#confirm'),/[а-яё]/i);
  await fits(page);
  const loaded=page.waitForResponse('**/api/public-routes');
  await page.click('#confirm-apply');
  await loaded;
  await page.locator('#xkeen-saved').waitFor();
  assert.ok(await page.isChecked(xkeen));
  assert.ok(await page.isChecked(auto));
  assert.ok(!await page.isChecked(enabled));
  assert.equal(state.applies.length,1);
  assert.deepEqual(state.plans.map(p=>p.action),['public_routes']);
 });
 test('Device source can be the only route and keeps other client rules intact '+width,async t=>{
  const policy={devices:[first,second],device_bridges:{[first]:'br0',[second]:'br0'},device_modes:{[first]:'manual',[second]:'all'},
   grants:{[first]:[],[second]:[]},xkeen_sources:{[second]:''}};
  const {page,state,preview}=await fixture(t,{width,lang,route:'lan-access',policy});
  await page.selectOption(receive,'peer:phone');
  await page.click('[data-lan-index="1"]');
  assert.equal(await page.inputValue(receive),'none');
  await page.click('[data-lan-index="0"]');
  assert.equal(await page.inputValue(receive),'peer:phone');
  await fits(page);
  const params=await preview(saveLAN);
  assert.equal(state.plans[0].lan_revision,'lan-1');
  assert.deepEqual(params.xkeen_sources,{[first]:peer.ID,[second]:''});
  assert.deepEqual(params.device_modes,policy.device_modes);
  assert.deepEqual(params.grants,policy.grants);
  assert.equal(params.peer_routes,undefined);
  if(lang==='en')assert.doesNotMatch(await page.innerText('#main')+await page.innerText('#confirm'),/[а-яё]/i);
 });
}

test('Copy an explicit selection when there are more than 32 targets, never truncate',async t=>{
 const entries=Array.from({length:512},(_,i)=>'site'+i+'.example.org');
 const {page,preview}=await fixture(t,{width:320,source:{entries}});
 assert.ok(await page.isDisabled(xkeen));
 assert.match(await page.innerText('#xkeen-issue'),/32/);
 await page.click('#xkeen-preview summary');
 assert.equal(await page.locator('[data-copy-index]').count(),512);
 await page.check('[data-copy-index="511"]');
 await page.click('#xkeen-copy');
 assert.equal(await page.inputValue(manual),entries.at(-1));
 assert.ok(!await page.isChecked(enabled));
 await page.fill(manual,entries.slice(0,32).join('\n'));
 await page.check('[data-copy-index="32"]');
 await page.click('#xkeen-copy');
 assert.match(await page.innerText('#xkeen-copy-status'),/32/);
 assert.equal(await page.inputValue(manual),entries.slice(0,32).join('\n'));
 await page.check(enabled);
 await fits(page);
 assert.deepEqual((await preview(submit)).entries,entries.slice(0,32));
});
test('An enabled import can always be disabled, even with missing files or an inactive policy',async t=>{
 for(const source of [{available:false,ready:false,entries:[]},{ready:false},{entries:[]}]){
  const {page,preview}=await fixture(t,{source,settings:{xkeen:true,xkeen_auto:true,xkeen_saved:['old.example.org']}});
  assert.ok(await page.isVisible('#xkeen-issue'));
  await page.uncheck(xkeen);
  assert.ok(await page.isDisabled(auto));
  assert.ok(!await page.isChecked(auto));
  assert.deepEqual(await preview(submit),{enabled:false,entries:[],revision,xkeen:false,xkeen_auto:false});
 }
});
test('Disabled manual entries do not count towards the combined active limit',async t=>{
 const entries=Array.from({length:31},(_,i)=>'item'+i+'.example.org');
 const {page,state,preview}=await fixture(t,{settings:{entries}});
 await page.check(xkeen);
 await page.check(enabled);
 assert.match(await page.innerText('#xkeen-issue'),/32/);
 await page.click(submit);
 assert.equal(state.plans.length,0);
 await page.uncheck(enabled);
 assert.equal((await preview(submit)).xkeen,true);
});
test('Resaving a frozen import reviews newest candidates, undo restores both switches',async t=>{
 const {page,preview}=await fixture(t,{settings:{xkeen:true,xkeen_saved:['old.example.org']}});
 await page.check(auto);
 await page.uncheck(xkeen);
 await page.click('#public-routes-form .draft-actions button');
 assert.ok(await page.isChecked(xkeen));
 assert.ok(!await page.isChecked(auto));
 await preview(submit);
 assert.match(await page.innerText('#confirm'),/old\.example\.org/);
 assert.match(await page.innerText('#confirm'),/docs\.example\.org/);
});
test('Wrong imported targets, wrong auto setting and short previews cannot be applied',async t=>{
 const {page,state}=await fixture(t);
 await page.check(xkeen);
 for(const key of ['wrongImport','wrongAuto','truncated']){
  state[key]=true;
  const cancelled=page.waitForResponse('**/api/actions/cancel');
  await page.click(submit);
  await cancelled;
  state[key]=false;
  assert.ok(!await page.isVisible('#confirm'));
 }
 assert.equal(state.cancels.length,3);
 assert.equal(state.applies.length,0);
});
test('Old API does not receive additional fields or source controls',async t=>{
 const {page,preview}=await fixture(t,{route:'routes',support:false});
 assert.equal(await page.locator('#public-xkeen,#xkeen-receive').count(),0);
 assert.deepEqual(await preview(submit),{enabled:false,entries:[],revision});
 const old=await fixture(t,{support:false,route:'lan-access',policy:{device_modes:{[first]:'all'}}});
 assert.equal(await old.page.locator(receive).count(),0);
 assert.equal((await old.preview(saveLAN)).xkeen_sources,undefined);
});
test('Saved public sources show derived prefixes only and can return to inherited mode',async t=>{
 const policy={device_modes:{[first]:'all'},xkeen_sources:{[first]:'phone'},peer_routes:{'@phone':['1.1.1.1/32'],phone:['192.168.8.0/24']}};
 const {page,preview}=await fixture(t,{route:'lan-access',policy});
 assert.equal(await page.innerText('#lan-xkeen-detail'),'1.1.1.1/32');
 await page.selectOption(receive,'inherit');
 assert.deepEqual((await preview(saveLAN)).xkeen_sources,{});
});
test('Disconnected source survives viewing the form and can be disabled or denied',async t=>{
 const policy={xkeen_sources:{[first]:'gone'}};
 const {page,preview}=await fixture(t,{route:'lan-access',policy});
 assert.equal(await page.inputValue(receive),'peer:gone');
 await page.selectOption(receive,'none');
 assert.deepEqual((await preview(saveLAN)).xkeen_sources,{[first]:''});
 await page.keyboard.press('Escape');
 await page.selectOption('[data-lan-mode]','deny');
 assert.equal(await page.locator(receive).count(),0);
 assert.deepEqual((await preview(saveLAN)).xkeen_sources,{});
});
test('Follow route source link, add a LAN client with only its public source',async t=>{
 const {page,preview}=await fixture(t,{policy:{mode:'off',devices:[],grants:{},device_modes:{}}});
 await page.click(toReceive);
 await page.click('#xkeen-receive a');
 await page.click('[data-lan-off] [data-lan-enable]');
 await page.click('[data-lan-open]');
 await page.locator('[data-lan-choice]').first().click();
 await page.selectOption(receive,'peer:phone');
 const params=await preview(saveLAN);
 assert.deepEqual(params.xkeen_sources,{[first]:'phone'});
 assert.deepEqual(params.device_modes,{[first]:'manual'});
 assert.deepEqual(params.grants,{[first]:[]});
});
test('Filtering an ordinary source retains its private grant and its fixed public grant',async t=>{
 const policy={subnets:['1.0.0.1/32'],grants:{[first]:['1.0.0.1/32']},device_modes:{[first]:'mixed'},
  peer_grants:{[first]:['spare']},peer_routes:{spare:['192.168.10.0/24','8.8.8.8/32']}};
 const {page,preview}=await fixture(t,{route:'lan-access',policy});
 await page.selectOption(receive,'peer:phone');
 assert.match(await page.innerText('.lan-peer-section'),/before filtering/);
 const changed=await preview(saveLAN);
 assert.deepEqual(changed.peer_grants,policy.peer_grants);
 assert.deepEqual(changed.device_modes,policy.device_modes);
 assert.deepEqual(changed.grants,policy.grants);
 assert.deepEqual(changed.xkeen_sources,{[first]:'phone'});
 await page.keyboard.press('Escape');
 await page.selectOption(receive,'inherit');
 const original=await preview(saveLAN);
 assert.equal(original.xkeen_sources,undefined);
 assert.deepEqual(original.peer_grants,policy.peer_grants);
});
test('Removing the last ordinary source leaves the selected public source usable',async t=>{
 const policy={device_modes:{[first]:'peers'},peer_grants:{[first]:['spare']},xkeen_sources:{[first]:'phone'}};
 const {page,preview}=await fixture(t,{route:'lan-access',policy});
 await page.click('[data-lan-peer-remove]');
 const kept=await preview(saveLAN);
 assert.deepEqual(kept.device_modes,{[first]:'manual'});
 assert.deepEqual(kept.xkeen_sources,policy.xkeen_sources);
 assert.deepEqual(kept.peer_grants,{[first]:[]});
});
test('An absent policy prevents activation, not copying to a manual draft',async t=>{
 const {page,state}=await fixture(t,{source:{ready:false}});
 assert.ok(await page.isDisabled(xkeen));
 assert.ok(await page.isDisabled(auto));
 assert.match(await page.innerText('#xkeen-issue'),/follow router rules/);
 await page.click('#xkeen-preview summary');
 await page.check('[data-copy-index="1"]');
 await page.click('#xkeen-copy');
 assert.equal(await page.inputValue(manual),'docs.example.org');
 assert.deepEqual(state.plans,[]);
 assert.equal(await page.inputValue('#egress-form select'),'xkeen-rules');
});
test('Malformed partial import responses cannot downgrade saved options to a legacy write',async t=>{
 const {page,state}=await fixture(t,{route:'routes',support:false,settings:{xkeen:true}});
 assert.equal(await page.locator('#public-routes-form').count(),0);
 assert.match(await page.innerText('#public-error'),/incomplete/i);
 assert.ok(await page.isVisible('#routes-form'));
 assert.deepEqual(state.plans,[]);
});

const options='#service-options',except=options+' [name=exclusions]',limit=options+' [name=limit]';
const service=i=>'#service-list [data-service="'+i+'"]';
function selection(overrides={}){
 const catalog=Array.from({length:7},(_,i)=>({id:'d-'+String(i).repeat(16),name:'Service '+i,entries:['s'+i+'.example.org','shared.example.org'],skipped:0,geo:false}));
 Object.assign(catalog[0],{id:'preset-youtube',preset:true,name:'Video <demo>'});
 Object.assign(catalog[1],{id:'g-1234567890abcdef',geo:true,skipped:3});
 catalog[2].entries=Array.from({length:32},(_,i)=>'long'+i+'.example.org');
 catalog[3].entries=['a'.repeat(63)+'.'+'b'.repeat(63)+'.example.org'];
 return {catalog,services:[],service_entries:[],exclusions:[],limit:32,service_ready:true,...overrides};
}
test('XKeen has one editor. The summary preserves subnet ownership and opens the saved settings',async t=>{
 const settings=selection({enabled:true,services:['preset-youtube'],entries:['docs.example.org'],
  owned:['9.9.9.9/32'],exclusions:['skip.example.org'],limit:39});
 const {page,state,view}=await fixture(t,{width:1440,route:'routes',lang:'ru',settings});
 const link=page.locator('nav [data-page=xkeen]');
 assert.equal(await link.innerText(),'XKeen');
 assert.equal(await link.getAttribute('href'),'#xkeen');
 assert.match(await page.innerText('#xkeen-summary'),/Video <demo>/);
 assert.equal(await page.locator('#public-routes-form').count(),0);
 assert.deepEqual(await page.locator('#routes-form').evaluate(form=>form.managedRoutes),settings.owned);
 assert.equal(await page.inputValue('#routes-form [name=routes]'),'192.168.10.0/24');
 view.pending=true;
 await page.click('#public-refresh');
 await page.locator('#manual-protected').waitFor();
 assert.ok(await page.isDisabled('#routes-form [type=submit]'));
 view.pending=false;
 await page.click('#xkeen-summary a');
 await page.click(services);
 await page.locator('#service-list').waitFor();
 assert.equal(await page.innerText('#main h1'),'XKeen');
 assert.equal(await link.getAttribute('aria-current'),'page');
 assert.equal(await page.locator('#public-routes-form').count(),1);
 assert.ok(await page.isChecked(service(0)));
 assert.equal(await page.inputValue(manual),settings.entries[0]);
 assert.equal(await page.inputValue(except),settings.exclusions[0]);
 assert.equal(await page.inputValue(limit),'39');
 assert.equal(await page.locator('#routes-form').count(),0);
 await page.click(custom);
 await page.fill(manual,'new.example.org');
 page.once('dialog',d=>d.dismiss());
 await page.click('nav [data-page=routes]');
 await page.waitForFunction(()=>location.hash==='#xkeen');
 assert.equal(await page.inputValue(manual),'new.example.org');
 assert.deepEqual(state.plans,[]);
 assert.deepEqual(state.applies,[]);
});
test('Full import can stay on while the saved manual list is off',async t=>{
 const {page,state}=await fixture(t,{width:320,route:'routes',
  settings:selection({xkeen:true,xkeen_saved:['1.1.1.1/32'],entries:['saved.example.org']})});
 const values=await page.locator('#xkeen-summary dd').allTextContents();
 assert.deepEqual(values,['On','All routes from XKeen','1 · Off']);
 await fits(page);
 await page.click('#xkeen-summary a');
 await page.locator(sharing).waitFor();
 assert.equal(await page.inputValue(manual),'saved.example.org');
 assert.ok(await page.isChecked(sharing));
 assert.equal(await page.inputValue(mode),'all');
 assert.deepEqual(state.plans,[]);
});
test('XKeen opens the chosen device without editing access or exposing identifiers in the URL',async t=>{
 const policy={devices:[first,second],device_bridges:{[first]:'br0',[second]:'br0'},
  grants:{[first]:[],[second]:[]},device_modes:{[first]:'deny',[second]:'manual'},xkeen_sources:{[second]:'phone'}};
 const {page,state}=await fixture(t,{width:320,policy,settings:selection()});
 await page.click(toReceive);
 assert.match(await page.innerText('[data-xkeen-client="0"]'),/Denied|Blocked|Prohibited/i);
 assert.match(await page.innerText('[data-xkeen-client="1"]'),/Phone <demo>/);
 await fits(page);
 assert.ok(!await page.isVisible('#public-routes'));
 assert.equal(await page.getAttribute(toReceive,'aria-pressed'),'true');
 assert.ok((await page.locator('#receive-heading').boundingBox()).y>=64);
 await page.click('[data-xkeen-client="1"]');
 await page.locator('[data-lan-xkeen]:focus').waitFor();
 assert.equal(new URL(page.url()).hash,'#lan-access');
 assert.equal(await page.inputValue(receive),'peer:phone');
 assert.match(await page.innerText('.lan-device[aria-pressed=true]'),/192\.0\.2\.8/);
 assert.deepEqual(state.plans,[]);
 assert.deepEqual(state.applies,[]);
});
test('Settings search waits for the XKeen catalog and opens the import details',async t=>{
 const {page,state}=await fixture(t,{width:390,route:'routes',lang:'ru',settings:selection()});
 let release;
 state.waitForRoutes=new Promise(resolve=>{release=resolve});
 await page.click('#settings-search-open');
 await page.fill('#settings-search-input','Раздавать маршруты XKeen');
 await page.press('#settings-search-input','Enter');
 await page.locator('.page-xkeen #public-content[aria-busy=true]').waitFor({state:'attached'});
 release();
 await page.locator('#full-import[open] #public-xkeen:focus').waitFor();
 await page.click('#settings-search-open');
 await page.fill('#settings-search-input','Сервисы XKeen');
 await page.press('#settings-search-input','Enter');
 await page.locator('#public-services:focus').waitFor();
 assert.deepEqual(state.plans,[]);
});
for(const [width,lang] of [[320,'ru'],[390,'en'],[1024,'ru'],[1440,'en']]){
 test('Selective XKeen services review raw names and resolved routes '+width,async t=>{
  const {page,preview,state}=await fixture(t,{width,lang,source:{ready:false},settings:selection()});
  await page.click(services);
  assert.equal(await page.locator('#service-list :checked').count(),0);
  assert.match(await page.innerText('#public-services'),lang==='en'?/Preset/:/Шаблон/);
  assert.match(await page.innerText('#public-services'),/Video <demo>/);
  await page.fill('#service-search','s1.EXAMPLE');
  assert.equal(await page.locator('.service-row:visible').count(),1);
  await page.check(service(1));
  await page.press('#service-search','Enter');
  await page.fill('#service-search','');
  assert.ok(await page.isDisabled(mode+' option[value=all]'));
  assert.equal(state.plans.length,0);
  await page.check(service(0));
  assert.ok(!await page.isChecked(sharing));
  await page.check(sharing);
  await page.click('[data-expand="3"]');
  await page.click(options+' summary');
  await page.fill(except,'SKIP.Example.org.\n8.8.8.8\n8.8.8.8');
  await page.fill(limit,'45');
  assert.ok(await page.isDisabled(mode+' option[value=combined]'));
  for(const theme of ['light','dark']){
   await page.evaluate(theme=>applyTheme(theme),theme);
   await fits(page);
  }
  assert.deepEqual(await preview(submit),{enabled:true,entries:[],revision,xkeen:false,xkeen_auto:false,
   services:['g-1234567890abcdef','preset-youtube'],exclusions:['skip.example.org','8.8.8.8/32'],limit:45});
  assert.equal(state.applies.length,0);
  assert.match(await page.innerText('#confirm'),/s0\.example\.org, s1\.example\.org, shared\.example\.org/);
  assert.match(await page.innerText('#confirm'),/Service 1, Video <demo>/);
  assert.match(await page.innerText('#confirm'),/9\.9\.9\.9\/32/);
  if(lang==='en')assert.doesNotMatch(await page.innerText('#main')+await page.innerText('#confirm'),/[а-яё]/i);
  await fits(page);
  const loaded=page.waitForResponse('**/api/public-routes');
  await page.click('#confirm-apply');
  await loaded;
  await page.locator('#service-saved').waitFor({state:'attached'});
  assert.ok(await page.isChecked(service(0)));
  assert.ok(await page.isChecked(service(1)));
  assert.equal(await page.inputValue(limit),'45');
  assert.equal(await page.inputValue(except),'skip.example.org\n8.8.8.8/32');
  assert.equal(state.applies.length,1);
  assert.equal(state.plans.length,1);
 });
}
test('Selected address overflow never truncates. Individual addresses can be added to the manual list',async t=>{
 const {page,state,preview}=await fixture(t,{width:320,settings:selection()});
 await page.click(services);
 await page.check(service(2));
 await page.check(service(0));
 await page.check(sharing);
 await page.click(submit);
 assert.match(await page.innerText('#service-issue'),/32/);
 assert.equal(state.plans.length,0);
 await page.uncheck(service(2));
 await page.click('[data-expand="2"]');
 await page.click('[data-add="2"][data-index="31"]');
 assert.equal(await page.inputValue(manual),'long31.example.org');
 assert.equal(await page.isChecked(service(2)),false);
 await fits(page);
 const params=await preview(submit);
 assert.deepEqual(params.services,['preset-youtube']);
 assert.deepEqual(params.entries,['long31.example.org']);
});
test('Full import and selective routing remain mutually exclusive. Undo restores the original mode',async t=>{
 const {page,state,preview}=await fixture(t,{settings:selection({xkeen:true,xkeen_auto:true})});
 assert.ok(await page.isDisabled(service(0)));
 assert.ok(await page.isDisabled(except));
 await page.selectOption(mode,'selected');
 await page.click(options+' summary');
 await page.fill(except,'1.2.3.4/24');
 assert.ok(await page.isDisabled(mode+' option[value=all]'));
 await page.click(submit);
 assert.match(await page.innerText('#service-issue'),/64/);
 await page.fill(except,'1.2.3.0/24');
 await page.click(services);
 await page.check(service(0));
 await page.fill(limit,'62');
 await page.click('#public-routes-form .draft-actions button');
 assert.equal(state.plans.length,0);
 assert.ok(await page.isChecked(auto));
 assert.ok(!await page.isChecked(service(0)));
 assert.equal(await page.inputValue(except),'');
 assert.equal(await page.inputValue(limit),'32');
 assert.deepEqual(await preview(submit),{enabled:false,entries:[],revision,xkeen:true,xkeen_auto:true,services:[],exclusions:[],limit:32});
});
test('A missing source permits withdrawal with saved targets. Invalid previews are cancelled',async t=>{
 const settings=selection({enabled:true,services:['happ'],service_entries:['saved.example.org'],service_ready:false});
 const {page,state,preview}=await fixture(t,{settings,source:{ready:false,available:false}});
 assert.ok(await page.isChecked(service(0)));
 assert.ok(await page.isDisabled(service(1)));
 await page.click(submit);
 assert.equal(state.plans.length,0);
 await page.uncheck(sharing);
 for(const index of [6,7,8,9,0]){
  state.badField=index;state.short=!index;
  const cancelled=page.waitForResponse('**/api/actions/cancel');
  await page.click(submit);
  await cancelled;
  assert.ok(!await page.isVisible('#confirm'));
 }
 state.short=false;
 assert.equal(state.applies.length,0);
 assert.equal(state.cancels.length,5);
 assert.equal((await preview(submit)).enabled,false);
 assert.match(await page.innerText('#confirm'),/saved.example.org/);
});
test('Partial selection data prevents a legacy overwrite',async t=>{
 const {page,state}=await fixture(t,{settings:{services:['s1']}});
 assert.equal(await page.locator('#public-routes-form').count(),0);
 assert.match(await page.innerText('#public-error'),/incomplete/i);
 assert.deepEqual(state.plans,[]);
});
test('Manual and service inputs have separate bounds. The limit applies after DNS resolution',async t=>{
 const entries=Array.from({length:32},(_,i)=>'manual'+i+'.example.org');
 const {page,preview,state}=await fixture(t,{settings:selection({entries})});
 await page.click(services);
 await page.check(service(2));
 await page.check(sharing);
 await page.click(options+' summary');
 for(const input of ['0','63','1.2','']){
  await page.fill(limit,input);
  await page.click(submit);
  assert.equal(state.plans.length,0);
 }
 await page.fill(limit,'62');
 const exclusions=Array.from({length:64},(_,i)=>'omit'+i+'.example.org');
 await page.fill(except,[...exclusions,'extra.example.org'].join('\n'));
 await page.click(submit);
 assert.equal(state.plans.length,0);
 await page.fill(except,exclusions.join('\n'));
 const p=await preview(submit);
 assert.equal(p.limit,62);
 assert.deepEqual(p.entries,entries);
 assert.deepEqual(p.exclusions,exclusions);
 assert.deepEqual(p.services,['d-2222222222222222']);
});
function compactSettings(overrides={}){
 return selection({compact:false,available_slots:62,candidate_count:3,...overrides});
}
test('One switch stops the combined share without changing reception, LAN or either exit node setting',async t=>{
 const settings=compactSettings({enabled:true,xkeen:true,xkeen_auto:true,entries:['manual.example.org'],
  xkeen_saved:['1.1.1.1/32'],owned:['1.1.1.1/32','9.9.9.9/32'],degraded:true,dns_missing:['absent.example.org'],dns_checked:14});
 const {page,preview,state}=await fixture(t,{width:320,settings});
 assert.equal(await page.inputValue(mode),'combined');
 assert.equal(await page.innerText('#xkeen-share-state'),'On · 2 routes');
 assert.match(await page.innerText('#public-routes-form'),/Skipped domains.*1 \/ 14.*\nabsent\.example\.org/);
 assert.ok(await page.isChecked(sharing));
 assert.ok(!await page.isVisible('#xkeen-incoming'));
 assert.equal(await page.locator('.xkeen-fold[open]').count(),0);
 await page.uncheck(sharing);
 assert.match(await page.innerText('#source-help'),/stop advertising/);
 await page.click(toReceive);
 assert.ok(await page.isChecked('[name=accept_routes]'));
 assert.ok(!await page.isVisible(sharing));
 await page.uncheck('[name=accept_routes]');
 await page.focus(toShare);
 await page.keyboard.press('Enter');
 assert.ok(!await page.isChecked(sharing));
 assert.equal(await page.getAttribute(toShare,'aria-pressed'),'true');
 await page.click('#public-routes-form .draft-actions button');
 assert.ok(await page.isChecked(sharing));
 assert.equal(await page.inputValue(mode),'combined');
 assert.ok(await page.isChecked(auto));
 await page.click(toReceive);
 assert.ok(!await page.isChecked('[name=accept_routes]'));
 await page.click(toShare);
 await page.uncheck(sharing);
 await fits(page);
 const params=await preview(submit);
 assert.deepEqual(params,{enabled:false,xkeen:false,xkeen_auto:false,entries:settings.entries,revision,services:[],exclusions:[],limit:32,compact:false});
 assert.deepEqual(state.plans,[{action:'public_routes',params}]);
 assert.deepEqual(state.applies,[]);
});
test('Compact import permits 64 total names only after opt-in. Reject partial previews',async t=>{
 const entries=Array.from({length:63},(_,i)=>'item'+i+'.example.org');
 const settings=compactSettings({entries:['manual.example.org']});
 const {page,preview,state}=await fixture(t,{width:390,source:{entries},settings});
 await page.check(sharing);
 await page.selectOption(mode,'combined');
 await page.check(auto);
 await page.click(submit);
 assert.match(await page.innerText('#xkeen-issue'),/32/);
 assert.equal(state.plans.length,0);
 await page.click(options+' summary');
 assert.ok(!await page.isChecked(compact));
 assert.match(await page.innerText('#compact-status'),/62.*3/);
 await page.check(compact);
 assert.ok(!await page.isVisible('#xkeen-issue'));
 await page.click(custom);
 await page.fill(manual,'manual.example.org\nextra.example.org');
 await page.click(submit);
 assert.match(await page.innerText('#xkeen-issue'),/64/);
 assert.equal(state.plans.length,0);
 await page.fill(manual,'manual.example.org');
 for(const key of ['badField','short']){
  state[key]=key==='badField'?10:true;
  const cancelled=page.waitForResponse('**/api/actions/cancel');
  await page.click(submit);
  await cancelled;
  state[key]=false;
  assert.ok(!await page.isVisible('#confirm'));
 }
 await fits(page);
 assert.deepEqual(await preview(submit),{enabled:true,entries:settings.entries,xkeen:true,xkeen_auto:true,revision,services:[],exclusions:[],limit:32,compact:true});
 assert.match(await page.innerText('#confirm'),/Merge adjacent addresses/);
 assert.doesNotMatch(await page.innerText('#main')+await page.innerText('#confirm'),/[а-яё]/i);
 assert.equal(state.cancels.length,2);
 assert.equal(state.applies.length,0);
});
test('Saved compact import, long DNS errors, search for incoming clients and egress inspection cause no writes',async t=>{
 const settings=compactSettings({xkeen:true,xkeen_saved:Array.from({length:64},(_,i)=>'site'+i+'.example.org'),compact:true,
  dns_checked:64,dns_missing:['a.example.org','<img src=x>','c.example.org','d.example.org'],degraded:true});
 const {page,state}=await fixture(t,{width:320,lang:'ru',settings});
 assert.ok(await page.isChecked(compact));
 assert.equal(await page.locator('#public-routes-form .note img').count(),0);
 await page.click('#public-routes-form .note summary');
 assert.match(await page.innerText('#public-routes-form .note details'),/4 \/ 64.*\n.*<img src=x>/);
 await page.click('#xkeen-egress summary');
 assert.equal(await page.inputValue('#egress-form select'),'xkeen-rules');
 await fits(page);
 await page.click('#settings-search-open');
 await page.fill('#settings-search-input','Принимать маршруты XKeen');
 await page.press('#settings-search-input','Enter');
 await page.locator('#xkeen-receive:focus').waitFor();
 assert.ok(!await page.isVisible(sharing));
 await page.click('#settings-search-open');
 await page.fill('#settings-search-input','объединять соседние адреса');
 await page.press('#settings-search-input','Enter');
 await page.locator('#service-options[open]:focus').waitFor();
 assert.ok(await page.isVisible(compact));
 assert.deepEqual(state.plans,[]);
});
test('Incomplete compact data must not downgrade an existing installation',async t=>{
 const {page,state}=await fixture(t,{settings:selection({compact:true})});
 assert.equal(await page.locator('#public-routes-form').count(),0);
 assert.match(await page.innerText('#public-error'),/incomplete/i);
 assert.deepEqual(state.plans,[]);
});
test('Paused router rules return only after explicit enable and a fresh review',async t=>{
 for(const source of ['all','combined']){
  const settings=compactSettings({paused_source:source,paused_auto:source==='combined',entries:['manual.example.org']});
  const {page,preview,state}=await fixture(t,{width:320,settings});
  assert.ok(!await page.isChecked(sharing));
  assert.equal(await page.inputValue(mode),source);
  assert.ok(!await page.isVisible(auto));
  assert.equal(await page.innerText('#xkeen-share-state'),'Off');
  await page.check(sharing);
  assert.ok(await page.isVisible(auto));
  assert.equal(await page.isChecked(auto),settings.paused_auto);
  assert.ok(await page.locator(submit).evaluate(button=>button.getBoundingClientRect().bottom<=innerHeight));
  assert.deepEqual(await preview(submit),{enabled:source==='combined',entries:settings.entries,xkeen:true,xkeen_auto:settings.paused_auto,revision,services:[],exclusions:[],limit:32,compact:false});
  assert.deepEqual(state.applies,[]);
 }
});
test('Receiver counts saved automatic grants, even without an explicit peer',async t=>{
 const policy={devices:[first,second],device_modes:{[first]:'all',[second]:'deny'}};
 const {page,state}=await fixture(t,{lang:'ru',width:320,settings:compactSettings({service_ready:false}),policy,grants:{[first]:38,[second]:0}});
 await page.click('#xkeen-configure');
 await page.locator('#xkeen-egress select:focus').waitFor();
 await page.click(toReceive);
 assert.match(await page.innerText('[data-xkeen-client="0"]'),/Разрешено маршрутов · 38/);
 assert.doesNotMatch(await page.innerText('[data-xkeen-client="1"]'),/Разрешено маршрутов/);
 await fits(page);
 assert.deepEqual(state.plans,[]);
});

for(const [width,lang] of [[320,'ru'],[1100,'en']]){
 test('Selective services require explicit peer and confirmation '+width,async t=>{
  const {page,state}=await fixture(t,{width,lang,sites:true});
  await page.waitForSelector('#sites-peer');
  await fits(page);
  await page.selectOption('#sites-peer','0');
  await page.uncheck('#site-setup [name=site1]');
  page.once('dialog',d=>d.dismiss());
  await page.click('#site-setup button');
  assert.equal(state.sites,undefined);
  page.once('dialog',d=>d.accept());
  await page.click('#site-setup button');
  await page.waitForSelector('#sites-off');
  assert.equal(state.sites.mode,'share');
  assert.equal(state.sites.peer,peer.ID);
  assert.equal(state.sites.mask,5);
  assert.equal(await page.locator('#domain-sites img').count(),0);
  page.once('dialog',d=>d.accept());
  await page.click('#sites-off');
  await page.waitForSelector('#sites-peer');
  await page.click(toReceive);
  await page.waitForSelector('#sites-client');
  await page.selectOption('#sites-peer','0');
  await page.selectOption('#sites-client','0');
  page.once('dialog',d=>d.accept());
  await page.click('#site-setup button');
  await page.waitForSelector('#sites-off');
  assert.equal(state.sites.mode,'use');
  assert.equal(state.sites.ip,'192.168.10.2');
  assert.equal(state.sites.mask,7);
  assert.equal(state.plans.length,0);
  await fits(page);
 });
}
