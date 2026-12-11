const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const {chromium}=require('playwright');
const path=require('node:path');
const web=path.resolve(__dirname,'../web'),origin='http://router.test';
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL});});
after(async()=>{await browser?.close();});
async function fixture(t,mode='wireguard',lang='en',release={}){
 const page=await browser.newPage();
 page.setDefaultTimeout(5000);
 t.after(()=>page.context().close());
 const errors=[],state={mode,trial:null,plans:[],applies:0,checks:0};
 const client={channel:mode?'awg':'',current:mode?'v1.106.4-r2':'1.106.4',latest:mode?'v1.106.4-r2':'1.106.4',available:false,status:'ok',...release};
 page.on('pageerror',e=>errors.push(e.message));
 t.after(()=>assert.deepEqual(errors,[]));
 await page.route('**/*',async route=>{
  const r=route.request(),url=new URL(r.url()),p=url.pathname;
  if(url.origin!==origin)return route.abort();
  if(p==='/')return route.fulfill({path:path.join(web,'index.html')});
  if(p.startsWith('/static/'))return route.fulfill({path:path.join(web,p.slice(8))});
  const json=obj=>route.fulfill({json:obj});
  if(p==='/api/session')return json({configured:true,authenticated:true,csrf:'test',version:'1.7.1'});
  if(p==='/api/update-notices')return json({client,panel:{status:'ok',available:false}});
  if(p==='/api/updates'){state.checks++;return json(client);}
  if(p==='/api/dashboard')return json({panel_version:'1.7.1',client_channel:client.channel,client_release:client.current,config:{port:8092},system:{architecture:'aarch64'},awg_trial:state.trial,jobs:[],
   tailscale:{online:true,backend_state:'Running',version:'1',health:[],self:{},prefs:{},peers:[]}});
  if(p==='/api/awg')return json({mode:state.mode||'wireguard',version:client.current,available:!!state.mode,installed:!!state.mode,editable:!!state.mode&&state.mode!=='external',trial:state.trial});
  if(p==='/api/actions/plan'){
   state.plans.push(r.postDataJSON());
   if(r.postDataJSON().action==='update_awg')return json({id:'upgrade-plan',changes:[{name:'Tailscale-AWG',before:client.current,after:client.latest}],commands:[],message:'Update'});
   return json({id:'fixture-plan',changes:[{name:'Транспорт Tailscale',before:'WireGuard',after:'AWG v3.1'}],commands:[],message:'Test'});
  }
  if(p==='/api/actions/apply'){
   if(r.postDataJSON().plan_id==='upgrade-plan'){state.applies++;client.current=client.latest;client.available=false;return json({id:'upgrade-job'});}
   state.applies++;
   state.mode='awg31';state.trial={id:'trial-id',remaining:120,phase:'pending'};
   return json({id:'job'});
  }
  if(p==='/api/jobs/upgrade-job')return json({label:'Обновление Tailscale-AWG',state:'done',log:[],result:{version:client.current}});
  if(p==='/api/jobs/job')return json({label:'Транспорт Tailscale',state:'done',log:[],result:{awg_trial:state.trial}});
  if(p==='/api/awg/confirm'){
   assert.equal(r.postDataJSON().id,'trial-id');state.trial=null;
   return json({message:'Транспорт Tailscale сохранён.'});
  }
  return json({});
 });
 await page.goto(origin+'/?lang='+lang+'#system');
 return {page,state};
}
test('standard client offers a separate installation plan without altering transport',async t=>{
 const {page,state}=await fixture(t,null,'ru');
 await page.locator('#awg-install').click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'install_awg',params:{}}]);
 assert.equal(state.applies,0);
 assert.equal(await page.locator('#awg-editor').count(),0);
});
test('local v3.1 generator, masked input and explicit confirmation after restart',async t=>{
 const {page,state}=await fixture(t);
 const select=page.locator('#awg-mode');
 await select.selectOption('awg');
 assert.match(await page.locator('#awg-section').innerText(),/awg sync/);
 await page.locator('#awg-generate').click();
 const input=page.locator('#awg-json');
 assert.equal(await input.getAttribute('type'),'password');
 const profile=JSON.parse(await input.inputValue());
 assert.match(profile.header_protection_key,/^[a-f0-9]{64}$/);
 assert.equal(profile.random_trailers,true);
 assert.equal(profile.disable_cookies,false);
 for(let i=1;i<=4;i++)assert.ok(profile['s'+i]>=12);
 for(const width of [320,390,768,1024,1440]){
  await page.setViewportSize({width,height:840});
  assert.equal(await page.locator('#awg-section').evaluate(x=>x.scrollWidth<=x.clientWidth+1),true,'overflow at '+width);
 }
 await page.locator('#awg-form [type=submit]').click();
 await page.locator('#confirm[open]').waitFor();
 assert.equal(await input.inputValue(),'');
 assert.equal(state.applies,0);
 assert.deepEqual(JSON.parse(state.plans[0].params.profile),profile);
 assert.ok(!(await page.locator('#confirm').innerText()).includes(profile.header_protection_key));
 assert.ok(!await page.evaluate(k=>JSON.stringify([localStorage,sessionStorage]).includes(k),profile.header_protection_key));
 await page.locator('#confirm-apply').click();
 await page.locator('#awg-confirm').waitFor();
 assert.equal(state.applies,1);
 assert.match(await page.locator('#awg-remaining').innerText(),/1[0-2][0-9]/);
 await page.reload();
 await page.locator('#awg-confirm').click();
 await page.locator('#awg-trial').waitFor({state:'hidden'});
 assert.equal(state.trial,null);
 assert.equal(await page.locator('#awg-section .pill').innerText(),'AWG v3.1');
});
test('v3 status, profile file selection and switching to standard WireGuard',async t=>{
 const {page,state}=await fixture(t,'awg3','ru');
 await page.locator('#awg-mode').waitFor();
 assert.equal(await page.locator('#awg-section .pill').innerText(),'AWG v3');
 await page.locator('#awg-file').setInputFiles({name:'test.json',mimeType:'application/json',buffer:Buffer.from('{"random_trailers":true}')});
 await page.waitForFunction(()=>document.querySelector('#awg-json').value!=='');
 await page.locator('#awg-mode').selectOption('wireguard');
 await page.locator('#awg-form [type=submit]').click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'awg',params:{mode:'wireguard'}}]);
});
test('external transport remains read-only',async t=>{
 const {page}=await fixture(t,'external');
 await page.locator('#awg-refresh').waitFor();
 assert.equal(await page.locator('#awg-mode,#awg-install').count(),0);
});

test('AWG check stays visible on the latest release even in WireGuard mode',async t=>{
 const {page,state}=await fixture(t,'wireguard','ru');
 await page.locator('#awg-mode').waitFor();
 assert.equal(await page.locator('#client-updates .pill').innerText(),'v1.106.4-r2');
 assert.equal(await page.locator('#check-update').innerText(),'Проверить обновления');
 await page.locator('#check-update').click();
 await page.waitForFunction(()=>!document.querySelector('#check-update').disabled);
 assert.equal(state.checks,1);
 assert.match(await page.locator('#update-info').innerText(),/актуальная версия v1\.106\.4-r2/);
 assert.equal(await page.locator('#update-info a').getAttribute('href'),'https://github.com/LiuTangLei/tailscale/releases/tag/v1.106.4-r2');
 assert.equal(state.plans.length,0);
 for(const width of [320,390,768,1024,1440]){
  await page.setViewportSize({width,height:840});
  assert.equal(await page.locator('#client-updates').evaluate(x=>x.scrollWidth<=x.clientWidth+1),true,'overflow at '+width);
 }
});

test('manual AWG upgrade previews exact revisions, applies only on confirmation and refreshes',async t=>{
 const {page,state}=await fixture(t,'awg31','en',{current:'v1.106.4-r1',available:true});
 await page.locator('#check-update').click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'update_awg',params:{}}]);
 assert.equal(state.applies,0);
 assert.match(await page.locator('#confirm').innerText(),/v1\.106\.4-r1[\s\S]+v1\.106\.4-r2/);
 assert.equal(await page.locator('#confirm-apply').innerText(),'Apply and restart');
 await page.locator('#confirm-apply').click();
 await page.waitForFunction(()=>document.querySelector('#client-updates .pill')?.textContent==='v1.106.4-r2');
 assert.equal(state.applies,1);
 assert.equal(await page.locator('#awg-section .pill').innerText(),'AWG v3.1');
});

test('AWG banner uses only the dedicated update plan and the fork changelog',async t=>{
 const {page,state}=await fixture(t,'awg31','en',{current:'v1.106.4-r1',available:true});
 await page.evaluate(()=>location.hash='overview');
 const row=page.locator('[data-update-component=client]');
 await row.waitFor();
 assert.match(await row.innerText(),/Tailscale-AWG/);
 assert.equal(await row.locator('a').getAttribute('href'),'https://github.com/LiuTangLei/tailscale/releases/tag/v1.106.4-r2');
 assert.equal(await row.locator('[data-update-action=update_client]').count(),0);
 await row.locator('[data-update-action=update_awg]').click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'update_awg',params:{}}]);
 assert.equal(state.applies,0);
});

test('a future AWG release is shown with no install action',async t=>{
 const {page,state}=await fixture(t,'awg31','en',{latest:'v1.106.4-r3',blocked:true});
 await page.locator('#check-update').click();
 await page.waitForFunction(()=>!document.querySelector('#check-update').disabled);
 assert.match(await page.locator('#update-info').innerText(),/Installation is unavailable/);
 assert.equal(state.plans.length,0);
 await page.evaluate(()=>location.hash='overview');
 const row=page.locator('[data-update-component=client]');
 await row.waitFor();
 assert.match(await row.innerText(),/v1\.106\.4-r3/);
 assert.equal(await row.locator('button').count(),0);
 assert.equal(await row.locator('a').getAttribute('href'),'https://github.com/LiuTangLei/tailscale/releases/tag/v1.106.4-r3');
});

test('AWG stale metadata cannot offer a stock update or advertise unsafe release links',async t=>{
 const {page}=await fixture(t,'awg31','en',{status:'stale',available:true,latest:'v1.106.4-r2/other'});
 await page.evaluate(()=>location.hash='overview');
 const row=page.locator('[data-update-component=client]');
 await row.waitFor();
 assert.equal(await row.locator('a,button').count(),0);
 assert.equal(await page.locator('[data-retry-updates]').count(),1);
});
