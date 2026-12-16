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
const manual='#public-routes-form textarea',submit='#public-routes-form [type=submit]';
const receive='[data-lan-xkeen]',saveLAN='#lan-access-form [type=submit]';
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL})});
after(async()=>{await browser?.close()});

async function fixture(t,{width=1024,lang='en',route='routes',policy={},settings={},source={},support=true}={}){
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
 const dashboard={panel_version:version,config:{auth_source:'Local',tun:'opkgtun8',port:8092},devices:{},jobs:[],system:{},
  lan_access:lan,lan_access_revision:'lan-1',xkeen_lan:support,tailscale:{online:true,backend_state:'Running',version:'1.106.6',
  health:[],self:{ID:'router'},prefs:{AdvertiseRoutes:['192.168.10.0/24'],RouteAll:true,ExitNodeID:''},peers:[peer,backup]}};
 await page.route('**/*',async r=>{
  const req=r.request(),url=new URL(req.url()),send=(json,status=200)=>r.fulfill({json,status});
  if(url.origin!==origin){errors.push(url.origin);return r.abort()}
  if(url.pathname==='/')return r.fulfill({path:path.join(web,'index.html')});
  if(url.pathname.startsWith('/static/'))return r.fulfill({path:path.join(web,url.pathname.slice(8))});
  if(url.pathname.startsWith('/api/actions/')){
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
   case '/api/public-routes':return send(view);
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
    }else if(body.action==='lan_access'){
     response.changes=[{name:'Маршруты XKeen · '+first,before:'Как в режиме доступа',after:'Не принимать'}];
    }else errors.push(body.action);
    return send(response);
   }
   case '/api/actions/cancel':state.cancels.push(req.postDataJSON());return send({});
   case '/api/actions/apply':{
    state.applies.push(req.postDataJSON());
    const p=state.plans.at(-1).params;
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
  ...[...document.querySelectorAll('#public-xkeen,.xkeen-choices,.lan-xkeen,#route-directions,#public-content,dialog[open]')].map(e=>e.scrollWidth-e.clientWidth)]);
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
 const {page,preview}=await fixture(t,{support:false});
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
 const {page,state}=await fixture(t,{support:false,settings:{xkeen:true}});
 assert.equal(await page.locator('#public-routes-form').count(),0);
 assert.match(await page.innerText('#public-error'),/incomplete/i);
 assert.ok(await page.isVisible('#routes-form'));
 assert.deepEqual(state.plans,[]);
});
