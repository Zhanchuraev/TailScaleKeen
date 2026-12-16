const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require('playwright');
const web=path.resolve(__dirname,'../web'),origin='http://profiles.test';
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL})});
after(async()=>{await browser?.close()});

async function fixture(t,width=1440,lang='en',theme='light'){
 const page=await browser.newPage({viewport:{width,height:900},colorScheme:theme});
 page.setDefaultTimeout(5000);
 const errors=[],active={hostname:'test-router',online:true,backend_state:'Running',accept_dns:true,accept_routes:true,
  server:'https://demo.example',advertise_routes:['192.0.2.0/24'],advertise_exit_node:false,key_expiry:new Date(Date.now()+3600000).toISOString()};
 const state={plans:[],applies:0,profiles:{
  supported:true,revision:'rev01',previous_id:'b102',can_add:true,active,
  profiles:[{id:'a201',nickname:'Office',tailnet:'test.example',account:'owner@example.org',selected:true},
   {id:'b102',nickname:'Office',tailnet:'another.example',account:'guest@example.org',selected:false,
    saved:{...active,saved_at:1720000000,server:'https://other.example',advertise_routes:['2001:db8:0:1:1234:abcd:9876:ef01/128'],accept_dns:false}}]
 }};
 page.on('pageerror',e=>errors.push(e.message));
 t.after(async()=>{await page.context().close();assert.deepEqual(errors,[])});
 await page.route('**/*',async r=>{
  const u=new URL(r.request().url()),p=u.pathname;
  if(u.origin!==origin)return r.abort();
  if(p==='/')return r.fulfill({path:path.join(web,'index.html')});
  if(p.startsWith('/static/'))return r.fulfill({path:path.join(web,p.slice(8))});
  const send=json=>r.fulfill({json});
  if(p==='/api/session')return send({authenticated:true,configured:true,version:'1.12.0',csrf:'fixture'});
  if(p==='/api/dashboard'){
   const dashboard={panel_version:'1.12.0',config:{},system:{},jobs:[],devices:{},tailscale:{online:true,backend_state:'Running',version:'1.0',prefs:{ControlURL:active.server},self:{ID:state.applies?'after':'before'},
     health:[],peers:[{ID:'p',HostName:state.applies?'new-device':'old-device',TailscaleIPs:['100.64.10.22']}]}};
   await state.dashboardDelay;
   return send(dashboard);
  }
  if(p==='/api/profiles')return send(state.profiles);
  if(p==='/api/actions/plan'){
   state.plans.push(r.request().postDataJSON());
   return send({id:'plan',changes:[],commands:[],message:'Смена профиля'});
  }
  if(p==='/api/actions/apply'){state.applies++;return send({id:'job'})}
  if(p==='/api/jobs/job'){
   if(state.waiting)return send({state:'running',label:'Смена профиля'});
   return send({label:'Смена профиля',state:'done',result:state.result||{}});
  }
  return send({});
 });
 await page.goto(origin+'/?lang='+lang+'#profiles');
 await page.locator('#profile-remember').waitFor();
 return {page,state};
}
test('profile selection uses exact IDs, resets stale dashboard requests, applies once',async t=>{
 const {page,state}=await fixture(t);
 assert.match(await page.locator('#profile-detail').innerText(),/Expires soon/);
 await page.locator('[data-profile-id="b102"]').click();
 const table=page.locator('.profile-compare');
 assert.match(await table.innerText(),/demo.example/);
 assert.match(await table.innerText(),/other.example/);
 let release;state.dashboardDelay=new Promise(resolve=>{release=resolve});
 const pending=page.evaluate(()=>{window.oldRequest=refresh(false)});
 await pending;
 await page.waitForFunction(()=>!!refreshBusy);
 await page.locator('#profile-switch').click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'switch_profile',params:{id:'b102',revision:'rev01'}}]);
 state.dashboardDelay=null;
 await page.locator('#confirm-apply').evaluate(b=>{b.click();b.click()});
 await page.waitForFunction(()=>data?.tailscale.self.ID==='after');
 release();
 await page.evaluate(()=>window.oldRequest);
 assert.equal(state.applies,1);
 assert.equal(await page.evaluate(()=>data.tailscale.peers[0].HostName),'new-device');
});
test('blocked network allows saving a non-secret comparison, unsupported and empty profiles stay distinct',async t=>{
 const {page,state}=await fixture(t);
 const reload=async()=>{await page.locator('#profiles-reload').click();await page.locator('#profiles[aria-busy=false]').waitFor()};
 state.profiles.blocked='Local network rules active';
 await reload();
 assert.ok(await page.locator('#profile-add').isDisabled());
 await page.locator('#profile-remember').click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'remember_profile',params:{id:'a201',revision:'rev01'}}]);
 await page.keyboard.press('Escape');
 await page.locator('[data-profile-id="b102"]').click();
 assert.equal(await page.locator('#profile-switch').count(),0);
 state.profiles.profiles=[];
 await reload();
 assert.match(await page.locator('#profiles').innerText(),/No saved networks/);
 state.profiles={supported:false,reason:'Unsupported client'};
 await reload();
 assert.match(await page.locator('#profiles').innerText(),/Unsupported client/);
 assert.equal(state.applies,0);
});
test('add a Headscale network, clear the key, keep the sign-in link',async t=>{
 const {page,state}=await fixture(t);
 await page.locator('#profile-add').click();
 const form=page.locator('#profile-form');
 await form.locator('[name=nickname]').fill('remote-office');
 await form.locator('select').selectOption('custom');
 await form.locator('[name=server]').fill('https://lab.example');
 await form.locator('[name=auth_key]').fill('test-key');
 await form.locator('[type=submit]').click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'add_profile',params:{nickname:'remote-office',server:'https://lab.example',hostname:'test-router',auth_key:'test-key',revision:'rev01'}}]);
 assert.equal(await form.locator('[name=auth_key]').inputValue(),'');
 state.result={needs_login:true,auth_url:'https://lab.example/confirm'};
 await page.locator('#confirm-apply').click();
 await page.locator('#job-result a').waitFor();
 assert.equal(await page.locator('#job-result a').getAttribute('href'),state.result.auth_url);
 assert.equal(await page.locator('#job-state').innerText(),'Sign-in required');
 assert.equal(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]).includes('test-key')),false);
});
test('active profile can retry sign-in, a pending approval cannot start another sign-in',async t=>{
 const {page,state}=await fixture(t);
 state.profiles.active.backend_state='NeedsLogin';
 await page.locator('#profiles-reload').click();
 await page.locator('#profile-login').click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'login_profile',params:{id:'a201',revision:'rev01'}}]);
 await page.keyboard.press('Escape');
 state.profiles.active.backend_state='NeedsMachineAuth';
 await page.locator('#profiles-reload').click();
 await page.locator('#profiles[aria-busy=false]').waitFor();
 assert.equal(await page.locator('#profile-login').count(),0);
 assert.match(await page.locator('#profile-detail').innerText(),/Wait for the server/);
 assert.equal(state.applies,0);
});
test('a lost apply response never replays the request and a fresh list allows another review',async t=>{
 const {page,state}=await fixture(t);
 await page.route('**/api/actions/apply',r=>{state.applies++;return r.abort()});
 await page.locator('[data-profile-id="b102"]').click();
 await page.locator('#profile-switch').click();
 await page.locator('#confirm-apply').click();
 await page.locator('#confirm-error:not(:empty)').waitFor();
 assert.equal(await page.locator('#confirm-apply').isVisible(),false);
 await page.keyboard.press('Escape');
 await page.waitForFunction(()=>data?.tailscale.self.ID==='after');
 await page.locator('[data-profile-id="b102"]').click();
 await page.locator('#profile-switch').click();
 await page.locator('#confirm-apply').waitFor();
 assert.equal(state.applies,1);
});
test('closing a running job still refreshes the new network and forgets the old device list',async t=>{
 const {page,state}=await fixture(t);
 state.waiting=true;
 await page.locator('[data-profile-id="b102"]').click();
 await page.locator('#profile-switch').click();
 await page.locator('#confirm-apply').click();
 await page.locator('#job-close').click();
 await page.locator('#nav a[data-page=peers]').click();
 assert.doesNotMatch(await page.locator('#main').innerText(),/old-device/);
 state.waiting=false;
 await page.locator('#main .peer-identity').filter({hasText:'new-device'}).first().waitFor();
 assert.doesNotMatch(await page.locator('#main').innerText(),/old-device/);
 assert.equal(state.applies,1);
});
test('responsive profile list and comparison in both languages and themes',async t=>{
 for(const [width,lang,theme] of [[320,'ru','light'],[390,'en','dark'],[1024,'ru','dark'],[1440,'en','light']]){
  const {page,state}=await fixture(t,width,lang,theme);
  state.profiles.profiles[1].nickname='<b>Not HTML</b>'+('x'.repeat(60));
  await page.locator('#profiles-reload').click();
  await page.locator('[data-profile-id="b102"]').click();
  await page.locator('#profile-switch').waitFor();
  assert.equal(await page.locator('#profiles b').count(),0);
  assert.equal(await page.locator('html').getAttribute('data-theme'),theme);
  if(lang==='en')assert.doesNotMatch(await page.locator('#main').innerText(),/[а-яё]/i);
  const fits=()=>page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth);
  assert.ok(await fits(),'comparison at '+width);
  await page.locator('#profile-add').click();
  await page.locator('#profile-form select').selectOption('custom');
  assert.ok(await fits(),'form at '+width);
 }
});
