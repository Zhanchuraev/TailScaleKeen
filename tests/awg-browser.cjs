const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const {chromium}=require('playwright');
const path=require('node:path');
const web=path.resolve(__dirname,'../web'),origin='http://router.test';
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL});});
after(async()=>{await browser?.close();});
async function fixture(t,mode='wireguard',lang='en',release={},start='awg'){
 const page=await browser.newPage();
 page.setDefaultTimeout(5000);
 t.after(()=>page.context().close());
 const errors=[],state={mode,trial:null,plans:[],applies:0,checks:0,generated:0,exports:0,awgReads:0};
 const client={channel:mode?'awg':'',current:mode?'v1.106.4-r4':'1.106.4',latest:mode?'v1.106.4-r4':'1.106.4',available:false,status:'ok',...release};
 page.on('pageerror',e=>errors.push(e.message));
 t.after(()=>assert.deepEqual(errors,[]));
 await page.route('**/*',async route=>{
  const r=route.request(),url=new URL(r.url()),p=url.pathname;
  if(url.origin!==origin)return route.abort();
  if(p==='/')return route.fulfill({path:path.join(web,'index.html')});
  if(p.startsWith('/static/'))return route.fulfill({path:path.join(web,p.slice(8))});
  const json=obj=>route.fulfill({json:obj});
  if(p==='/api/session')return json({configured:true,authenticated:true,csrf:'test',version:'1.9.0'});
  if(p==='/api/update-notices')return json({client,panel:{status:'ok',available:false}});
  if(p==='/api/updates'){state.checks++;return json(client);}
  if(p==='/api/dashboard')return json({panel_version:'1.9.0',client_channel:client.channel,client_release:client.current,config:{port:8092},system:{architecture:'aarch64'},awg_trial:state.trial,jobs:[],
   tailscale:{online:true,backend_state:'Running',version:release.stock||'1.106.4',health:[],self:{},prefs:{},peers:[]}});
  if(p==='/api/awg'){
   state.awgReads++;
   return json({mode:state.mode||'wireguard',version:client.current,available:!!state.mode,installed:!!state.mode,editable:!!state.mode&&state.mode!=='external',trial:state.trial,
    install_version:'v1.106.4-r4',downgrade_from:release.downgrade_from,install_blocked:release.install_blocked||'',restore_allowed:state.mode==='wireguard'});
  }
  if(p==='/api/awg/generate'||p==='/api/awg/export'){
   assert.equal(r.method(),'POST');
   assert.equal(r.headers()['x-csrf-token'],'test');
   assert.deepEqual(r.postDataJSON(),{});
   if(p.endsWith('generate'))state.generated++;else state.exports++;
   return json({profile:{header_protection_key:'c'.repeat(64),s1:15,s2:19,s3:17,s4:20,random_trailers:true,disable_cookies:false}});
  }
  if(p==='/api/actions/plan'){
   state.plans.push(r.postDataJSON());
   if(['install_awg','restore_official'].includes(r.postDataJSON().action))return json({id:'switch-plan',changes:[{name:'Tailscale',before:client.current,after:mode?'1.106.5':'v1.106.4-r4'}],commands:[],message:'Switch'});
   if(r.postDataJSON().action==='update_awg')return json({id:'upgrade-plan',changes:[{name:'Tailscale-AWG',before:client.current,after:client.latest}],commands:[],message:'Update'});
   return json({id:'fixture-plan',changes:[{name:'Транспорт Tailscale',before:'WireGuard',after:'AWG v3.1'}],commands:[],message:'Test'});
  }
  if(p==='/api/actions/apply'){
   if(r.postDataJSON().plan_id==='switch-plan'){
    state.applies++;state.mode=state.mode?null:'wireguard';
    client.channel=state.mode?'awg':'';
    client.current=client.latest=state.mode?'v1.106.4-r4':'1.106.5';
    return json({id:'upgrade-job'});
   }
   if(r.postDataJSON().plan_id==='upgrade-plan'){state.applies++;client.current=client.latest;client.available=false;return json({id:'upgrade-job'});}
   state.applies++;
   state.mode='awg31';state.trial={id:'trial-id',remaining:120,phase:'pending'};
   return json({id:'job'});
  }
  if(p==='/api/jobs/upgrade-job'&&state.dropNextStatus){state.dropNextStatus=false;return route.abort();}
  if(p==='/api/jobs/upgrade-job')return json({label:'Обновление Tailscale-AWG',state:'done',log:[],result:{version:client.current}});
  if(p==='/api/jobs/job')return json({label:'Транспорт Tailscale',state:'done',log:[],result:{awg_trial:state.trial}});
  if(p==='/api/awg/rollback'){
   assert.equal(r.postDataJSON().id,'trial-id');
   state.trial=null;state.mode='wireguard';return json({id:'rollback'});
  }
  if(p==='/api/jobs/rollback')return json({label:'Rollback',state:'done',log:[],result:{}});
  if(p==='/api/awg/confirm'){
   assert.equal(r.postDataJSON().id,'trial-id');state.trial=null;
   return json({message:'Транспорт Tailscale сохранён.'});
  }
  return json({});
 });
 await page.goto(origin+'/?lang='+lang+'#'+start);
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
test('explicit v3.1 generator, masked input and explicit confirmation after restart',async t=>{
 const {page,state}=await fixture(t);
 const select=page.locator('#awg-mode');
 await select.selectOption('awg');
 await page.locator('.awg-help summary').click();
 assert.match(await page.locator('#awg-section').innerText(),/awg sync/);
 await page.locator('#awg-generate').click();
 await page.waitForFunction(()=>document.querySelector('#awg-json').value!=='');
 assert.equal(state.generated,1);
 const input=page.locator('#awg-json');
 assert.equal(await input.getAttribute('type'),'password');
 const profile=JSON.parse(await input.inputValue());
 assert.match(profile.header_protection_key,/^[a-f0-9]{64}$/);
 assert.equal(profile.random_trailers,true);
 assert.ok(!profile.disable_cookies);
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
 assert.equal(await page.locator('#awg-current').innerText(),'AWG v3.1');
});
test('v3 status, profile file selection and switching to standard WireGuard',async t=>{
 const {page,state}=await fixture(t,'awg3','ru');
 await page.locator('#awg-mode').waitFor();
 assert.equal(await page.locator('#awg-current').innerText(),'AWG v3');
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
 assert.equal(await page.locator('#client-updates .pill').innerText(),'v1.106.4-r4');
 assert.equal(await page.locator('#check-update').innerText(),'Проверить обновления');
 await page.locator('#check-update').click();
 await page.waitForFunction(()=>!document.querySelector('#check-update').disabled);
 assert.equal(state.checks,1);
 assert.match(await page.locator('#update-info').innerText(),/Актуальная сборка Tailscale-AWG v1\.106\.4-r4/);
 assert.equal(await page.locator('#update-info a').getAttribute('href'),'https://github.com/LiuTangLei/tailscale/releases/tag/v1.106.4-r4');
 assert.equal(state.plans.length,0);
 for(const width of [320,390,768,1024,1440]){
  await page.setViewportSize({width,height:840});
  assert.equal(await page.locator('#client-updates').evaluate(x=>x.scrollWidth<=x.clientWidth+1),true,'overflow at '+width);
 }
});

test('manual AWG upgrade previews exact revisions, applies only on confirmation and refreshes',async t=>{
 const {page,state}=await fixture(t,'awg31','en',{current:'v1.106.4-r2',available:true});
 await page.locator('#check-update').click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'update_awg',params:{}}]);
 assert.equal(state.applies,0);
 assert.match(await page.locator('#confirm').innerText(),/v1\.106\.4-r2[\s\S]+v1\.106\.4-r4/);
 assert.equal(await page.locator('#confirm-apply').innerText(),'Apply and restart');
 await page.locator('#confirm-apply').click();
 await page.waitForFunction(()=>document.querySelector('#client-updates .pill')?.textContent==='v1.106.4-r4');
 assert.equal(state.applies,1);
 assert.equal(await page.locator('#awg-current').innerText(),'AWG v3.1');
});

test('AWG banner uses only the dedicated update plan and the fork changelog',async t=>{
 const {page,state}=await fixture(t,'awg31','en',{current:'v1.106.4-r2',available:true});
 await page.evaluate(()=>location.hash='overview');
 const row=page.locator('[data-update-component=client]');
 await row.waitFor();
 assert.match(await row.innerText(),/Tailscale-AWG/);
 assert.equal(await row.locator('a').getAttribute('href'),'https://github.com/LiuTangLei/tailscale/releases/tag/v1.106.4-r4');
 assert.equal(await row.locator('[data-update-action=update_client]').count(),0);
 await row.locator('[data-update-action=update_awg]').click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'update_awg',params:{}}]);
 assert.equal(state.applies,0);
});

test('a future AWG release is shown with no install action',async t=>{
 const {page,state}=await fixture(t,'awg31','en',{latest:'v1.106.4-r5',blocked:true});
 await page.locator('#check-update').click();
 await page.waitForFunction(()=>!document.querySelector('#check-update').disabled);
 assert.match(await page.locator('#update-info').innerText(),/Installation is unavailable/);
 assert.equal(state.plans.length,0);
 await page.evaluate(()=>location.hash='overview');
 const row=page.locator('[data-update-component=client]');
 await row.waitFor();
 assert.match(await row.innerText(),/v1\.106\.4-r5/);
 assert.equal(await row.locator('button').count(),0);
 assert.equal(await row.locator('a').getAttribute('href'),'https://github.com/LiuTangLei/tailscale/releases/tag/v1.106.4-r5');
});

test('AWG stale metadata cannot offer a stock update or advertise unsafe release links',async t=>{
 const {page}=await fixture(t,'awg31','en',{status:'stale',available:true,latest:'v1.106.4-r4/other'});
 await page.evaluate(()=>location.hash='overview');
 const row=page.locator('[data-update-component=client]');
 await row.waitFor();
 assert.equal(await row.locator('a,button').count(),0);
 assert.equal(await page.locator('[data-retry-updates]').count(),1);
});

test('stock installation and ordinary updates leave optional AWG untouched',async t=>{
 const {page,state}=await fixture(t,null,'en',{latest:'1.106.5',available:true},'system');
 await page.locator('#check-update').waitFor();
 assert.equal(state.awgReads,0);
 assert.equal(state.generated,0);
 assert.equal(state.exports,0);
 assert.equal(await page.locator('#awg-install,#awg-form').count(),0);
 await page.locator('#check-update').click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'update_client',params:{}}]);
 assert.equal(state.applies,0);
 await page.locator('#confirm .dialog-actions [value=cancel]').click();
 await page.locator('#nav a[data-page=awg]').click();
 await page.locator('#awg-install').waitFor();
 assert.equal(state.awgReads,1);
 assert.equal(state.generated,0);
 assert.equal(state.exports,0);
});
test('Tailnet Lock prevents downgrade while profile generation remains available',async t=>{
 const {page,state}=await fixture(t,null,'en',{stock:'1.106.5',install_blocked:'Понижение версии запрещено. Tailnet Lock включён или его состояние не подтверждено.'});
 await page.locator('#awg-install').waitFor();
 assert.equal(await page.locator('#awg-install').isDisabled(),true);
 assert.equal(await page.locator('#awg-downgrade').count(),0);
 assert.match(await page.locator('#awg-section').innerText(),/Downgrade blocked.*Tailnet Lock/);
 await page.locator('#awg-create-file').click(); // dismiss native download prompt
 assert.equal(state.generated,0);
 page.once('dialog',d=>d.accept());
 const download=page.waitForEvent('download',{timeout:5000});
 await page.locator('#awg-create-file').click();
 assert.equal((await download).suggestedFilename(),'tailscale-awg-profile.json');
 assert.equal(state.generated,1);
 assert.equal(state.applies,0);
 assert.equal(state.plans.length,0);
 for(const width of [320,390,768,1024,1440]){
  await page.setViewportSize({width,height:840});
  assert.ok(await page.locator('#awg-section').evaluate(x=>x.scrollWidth<=x.clientWidth+1),'overflow at '+width);
 }
});
test('install and restore both require confirmation, then refresh the active channel',async t=>{
 const {page,state}=await fixture(t,null,'en');
 await page.locator('#awg-install').click();
 assert.equal(state.applies,0);
 await page.locator('#confirm-apply').click();
 await page.locator('#awg-restore').waitFor();
 assert.equal(await page.locator('#awg-current').innerText(),'WireGuard');
 assert.equal(state.applies,1);
 await page.locator('#job-close').click();
 await page.locator('#awg-restore').click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'install_awg',params:{}},{action:'restore_official',params:{}}]);
 assert.equal(state.applies,1);
 await page.locator('#confirm-apply').click();
 await page.locator('#awg-install').waitFor();
 assert.equal(state.applies,2);
 assert.equal(state.mode,null);
});
test('active AWG blocks stock restore, export is opt-in and does not populate the editor',async t=>{
 const {page,state}=await fixture(t,'awg31','en',{official_latest:'1.106.5',official_newer:true});
 await page.locator('#awg-export').waitFor();
 assert.equal(state.exports,0);
 assert.equal(await page.locator('#awg-restore').isDisabled(),true);
 await page.locator('#check-update').click();
 await page.waitForFunction(()=>!document.querySelector('#check-update').disabled);
 assert.match(await page.locator('#awg-comparison').innerText(),/newer official version.*1\.106\.5/s);
 await page.locator('#awg-export').click();
 assert.equal(state.exports,0);
 page.once('dialog',d=>d.accept());
 const download=page.waitForEvent('download',{timeout:5000});
 await page.locator('#awg-export').click();
 const saved=await download;
 assert.equal(saved.suggestedFilename(),'tailscale-awg-profile.json');
 const bytes=await require('node:fs/promises').readFile(await saved.path(),'utf8');
 assert.equal(JSON.parse(bytes).header_protection_key,'c'.repeat(64));
 assert.equal(state.exports,1);
 assert.equal(await page.locator('#awg-json').inputValue(),'');
 assert.ok(!(await page.content()).includes('c'.repeat(64)));
 assert.ok(!await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]).includes('c'.repeat(64))));
 assert.equal(state.applies,0);
});
test('invalid file cannot be applied, replacing it works and a trial can be rolled back',async t=>{
 const {page,state}=await fixture(t);
 await page.locator('#awg-mode').selectOption('awg');
 for(const data of ['[]','invalid',' '.repeat(61441)]){
  await page.locator('#awg-file').setInputFiles({name:'invalid.json',mimeType:'application/json',buffer:Buffer.from(data)});
  await page.locator('#awg-error').waitFor();
  assert.equal(await page.locator('#awg-form [type=submit]').isDisabled(),true);
 }
 assert.equal(state.plans.length,0);
 await page.locator('#awg-file').setInputFiles({name:'test.json',mimeType:'application/json',buffer:Buffer.from('{\n"random_trailers":true\n}')});
 await page.locator('#awg-form [type=submit]').click();
 await page.locator('#confirm-apply').click();
 await page.locator('#awg-rollback').click();
 await page.locator('#awg-trial').waitFor({state:'hidden'});
 await page.locator('#awg-mode').waitFor();
 assert.equal(await page.locator('#awg-mode').inputValue(),'wireguard');
 assert.equal(state.trial,null);
});

test('manually accepting the exact downgrade opens a preview and consumes one consent',async t=>{
 const {page,state}=await fixture(t,null,'en',{stock:'1.106.5',downgrade_from:'1.106.5'});
 const consent=page.getByRole('checkbox',{name:/I understand the risk/});
 const install=page.locator('#awg-install');
 await consent.waitFor();
 assert.equal(await consent.isChecked(),false);
 assert.equal(await install.isDisabled(),true);
 assert.match(await page.locator('#awg-downgrade-note').innerText(),/1\.106\.5.*1\.106\.4[\s\S]+Tailnet Lock/);
 await consent.check();
 await consent.uncheck();
 assert.equal(await install.isDisabled(),true);
 await consent.check();
 await install.click();
 await page.locator('#confirm[open]').waitFor();
 assert.deepEqual(state.plans,[{action:'install_awg',params:{downgrade_from:'1.106.5',downgrade_to:'v1.106.4-r4'}}]);
 assert.equal(state.applies,0);
 await page.locator('#confirm .dialog-actions [value=cancel]').click();
 assert.equal(await consent.isChecked(),false);
 assert.equal(await install.isDisabled(),true);
 assert.equal(state.applies,0);
});
test('a stale version cannot be confirmed for a downgrade',async t=>{
 const {page,state}=await fixture(t,null,'ru',{stock:'1.106.6',downgrade_from:'1.106.5'});
 await page.locator('#awg-install').waitFor();
 assert.equal(await page.locator('#awg-install').isDisabled(),true);
 assert.equal(await page.locator('#awg-downgrade').count(),0);
 assert.equal(state.plans.length,0);
});

test('a disconnected job poll retries only the status and keeps a single installation',async t=>{
 const {page,state}=await fixture(t,null,'en');
 state.dropNextStatus=true;
 await page.locator('#awg-install').click();
 await page.locator('#confirm-apply').click();
 await page.locator('#job-state').filter({hasText:'Reconnecting'}).waitFor();
 await page.locator('#awg-restore').waitFor();
 assert.equal(state.applies,1);
 assert.equal(state.plans.length,1);
});

test('cancelling an AWG preview restores only the local masked draft', async t=>{
 const {page,state}=await fixture(t);
 await page.locator('#awg-mode').selectOption('awg');
 await page.locator('#awg-generate').click();
 await page.waitForFunction(()=>document.querySelector('#awg-json').value!=='');
 const field=page.locator('#awg-json'), original=await field.inputValue();
 await page.locator('#awg-form [type=submit]').click();
 await page.locator('#confirm[open]').waitFor();
 assert.equal(await field.inputValue(),'');
 await page.keyboard.press('Escape');
 await page.locator('#awg-form [type=submit]:enabled').waitFor();
 assert.equal(await field.inputValue(),original);
 assert.equal(state.applies,0);
 assert.equal(state.generated,1);
});
