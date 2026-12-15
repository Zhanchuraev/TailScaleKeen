const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs/promises');
const path=require('node:path');
const {chromium}=require('playwright');
const web=path.resolve(__dirname,'../web'),origin='http://network.test';
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL})});
after(async()=>{await browser?.close()});

async function fixture(t,width,lang){
 const page=await browser.newPage({viewport:{width,height:960},colorScheme:width===1490?'dark':'light'});
 page.setDefaultTimeout(6000);
 const errors=[],calls=[],fixture={epoch:'first',delay:null,age:0,control6:'warn',snap:null};
 page.on('pageerror',e=>errors.push(e.message));
 t.after(async()=>{await page.context().close();assert.deepEqual(errors,[])});
 const peers=['Notebook','Gateway','Files','Phone','Tablet','Branch'].map((HostName,i)=>({
  ID:'device'+i,HostName,Online:i!==4,Active:i<3,OS:'Linux',TailscaleIPs:['100.64.10.'+(i+2)],
  CurAddr:i===0?'192.0.2.1:1234':'',Relay:'ams',PeerRelay:i===2?'peer':null
 }));
 const now=Math.floor(Date.now()/1000);
 const snap={at:now,data:{
  metrics:{state:'ok',paths:['direct','derp','relay'].map((path,i)=>({path,rx:26010000/(i+1),tx:7893000/(i+1)}))},
  routing:{complete:true,truncated:false,routes:[
   {prefix:'192.168.10.0/24',via:'br0',source:'local',online:true,issues:['local-overlap']},
   {prefix:'192.168.10.0/24',via:'device1',source:'peer',online:true,primary:true,installed:false,issues:['local-overlap']},
   {prefix:'10.0.0.0/16',via:'device2',source:'peer',online:true,primary:true,installed:true,issues:[]},
   {prefix:'10.77.88.0/24',source:'advertised',issues:[]}
  ],integrations:['xkeen','xkeenwebui','zerotier','hydraroute','neofit'].map((id,i)=>({id,state:i<3?'detected':'unknown',evidence:i===2?['interface','route']:i<2?['service']:[]}))}
 }};
 fixture.snap=snap;
 await page.route('**/*',async route=>{
  const request=route.request(),u=new URL(request.url()),send=(data,status=200)=>route.fulfill({json:data,status});
  if(u.origin!==origin){errors.push(u.origin);return route.abort()}
  if(u.pathname==='/')return route.fulfill({path:path.join(web,'index.html'),headers:{'Content-Security-Policy':"default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:"}});
  if(u.pathname.startsWith('/static/'))return route.fulfill({path:path.join(web,u.pathname.slice(8))});
  const epoch=fixture.epoch;
  if(request.method()==='POST')assert.equal(request.headers()['x-csrf-token'],'fixture');
  switch(u.pathname){
   case '/api/session':return send({configured:true,authenticated:true,version:'1.11.1',user:'fixture',csrf:'fixture'});
   case '/api/dashboard':return send({panel_version:'1.11.1',config:{auth_source:'Local',tun:'opkgtun0',port:8092},system:{uptime:300},metrics:{rx_bytes:12000,tx_bytes:3000},
    tailscale:{monitor_epoch:epoch,backend_state:'Running',online:true,version:'1.106.6',health:[],prefs:{RouteAll:true,ControlURL:'https://private.invalid'},self:{ID:'self',HostName:'Keenetic Ultra',TailscaleIPs:['100.64.10.1'],KeyExpiry:new Date(Date.now()+86400000).toISOString()},peers},
    devices:{},jobs:[]});
   case '/api/monitor':calls.push('passive');return send({epoch,sample:snap,checks:null});
   case '/api/monitor/check':
    assert.deepEqual(request.postDataJSON(),{});calls.push('active');
    await fixture.delay;
    return send({epoch,sample:snap,server_time:now+600,checks:{at:now+600-fixture.age,data:{dns:'ok',control4:'ok',control6:fixture.control6,magic:'ok',derp:'ok',adguard:'unknown',adguard_configured:true,mtu_state:'ok',mtu:1280,regions:[{code:'901',ms:14.25}],notes:'never-in-report'}}});
   case '/api/client-tools':{
    const req=request.postDataJSON();
    assert.deepEqual(req,{kind:'icmp',id:'device0',target:'100.64.10.2'});
    calls.push('ping');
    const i=calls.filter(k=>k==='ping').length;
    return send({state:'ok',target:req.target,ICMP:i===2?{state:'no-reply'}:i===6?{state:'unsupported'}:{state:'ok',ms:6*i}});
   }
   case '/api/update-notices':return send({client:{status:'ok'},panel:{status:'ok'}});
   default:errors.push(u.pathname);return send({},404);
  }
 });
 await page.goto(origin+'/?lang='+lang+'#overview');
 await page.locator('#mon-summary .mon-attention').waitFor();
  if(process.env.TSK_PREVIEWS&&width===1440)await page.screenshot({path:path.join(process.env.TSK_PREVIEWS,'overview-'+width+'.png')});
 await page.locator('#mon-summary').click();
 await page.locator('.mon-root').waitFor();
 return {page,calls,fixture};
}

async function visual(page,width,name){
 const overflow=await page.evaluate(()=>[document.documentElement.scrollWidth-innerWidth,
   ...[...document.querySelectorAll('#mon-content,.mon-tabs,.mon-row,.mon-check,.mon-controls,.mon-peer')].map(e=>e.scrollWidth-e.clientWidth)]);
 assert.ok(overflow.every(n=>n<2),JSON.stringify(overflow));
 if(process.env.TSK_PREVIEWS){
  await page.evaluate(()=>document.fonts.ready);
  await page.screenshot({path:path.join(process.env.TSK_PREVIEWS,name+'-'+width+'.png'),fullPage:true});
 }
}

for(const [width,lang] of [[320,'ru'],[390,'en'],[1024,'en'],[1440,'ru'],[1490,'ru']]){
 test('network map, routes, checks and export at '+width,async t=>{
  const {page,calls}=await fixture(t,width,lang);
  await page.locator('.mon-group small').first().waitFor();
  assert.deepEqual(calls,['passive']);
  assert.match(await page.locator('#mon-notice').innerText(),/истекает|expires/);
  const groups=page.locator('.mon-branch');
  assert.equal(await groups.count(),5);
  for(const [i,n] of ['Notebook','Gateway','Files','Phone','Tablet'].entries())assert.match(await groups.nth(i).innerText(),new RegExp(n));
  assert.equal(await page.evaluate(()=>panelMonitor.pathLabel({Active:false,Online:true,Relay:'ams',CurAddr:'old'})),lang==='ru'?'Без обмена':'Idle');
  await visual(page,width,'map');
  await page.click('[data-mon="routes"]');
  assert.equal(await page.locator('.mon-check').count(),5);
  assert.match(await page.locator('#mon-body').innerText(),/Есть в таблице 52|In table 52/);
  assert.match(await page.locator('#mon-body').innerText(),/Нет в таблице 52|Absent in table 52/);
  await visual(page,width,'routes');
  await page.check('#mon-overlap');
  assert.equal(await page.locator('.mon-row:not(.mon-heading)').count(),2);
  await page.fill('#mon-filter','gateway');
  assert.equal(await page.locator('.mon-row:not(.mon-heading)').count(),1);
  await page.evaluate(()=>panelMonitor.tick());
  assert.equal(await page.locator('#mon-filter').inputValue(),'gateway');
  assert.deepEqual(calls,['passive']);
  await page.click('#mon-run');
  await page.locator('.mon-regions').waitFor();
  assert.match(await page.locator('#mon-notice').innerText(),/IPv6/);
  assert.deepEqual(calls,['passive','active']);
  await visual(page,width,'checks');
  const get=page.waitForEvent('download');
  await page.click('#mon-save');
  const s=await fs.readFile(await (await get).path(),'utf8');
  assert.doesNotMatch(s,/100\.64|192\.|10\.77|invalid|Notebook|Gateway|device[0-9]|never-in-report|private|ams|901|Keenetic/);
  assert.equal(JSON.parse(s).routes.flagged,2);
  assert.equal(JSON.parse(s).routes.installed_entries,1);
  assert.equal(JSON.parse(s).checks.control4,'ok');
  await page.click('[data-mon="history"]');
  await visual(page,width,'history');
 });
}

test('ICMP sample history, unsupported probe, reset and cancellation',async t=>{
 const {page,calls}=await fixture(t,390,'ru');
 await page.click('[data-mon="history"]');
 await page.click('#mon-measure');
 await page.waitForFunction(()=>document.querySelectorAll('.mon-plot>div').length===5);
 assert.match(await page.locator('#mon-body').innerText(),/20%/);
 await visual(page,390,'latency');
 await page.click('#mon-measure');
 await page.locator('#mon-body .mon-attention').waitFor();
 assert.equal(await page.locator('.mon-plot>div').count(),5);
 await page.click('#mon-measure');
 await page.locator('.mon-plot>div').nth(5).waitFor();
 await page.click('[data-mon="routes"]');
 await page.waitForTimeout(1250);
 assert.equal(calls.filter(v=>v==='ping').length,7);
 await page.click('[data-mon="history"]');
 await page.selectOption('#mon-target','device1');
 assert.equal(await page.locator('.mon-plot').count(),0);
});

test('expired checks, untrusted names, absent fields and offline clients',async t=>{
 const {page,fixture:state}=await fixture(t,390,'en');
 state.age=301;
 await page.click('#mon-run');
 await page.getByText('Results expired.',{exact:false}).waitFor();
 assert.equal(await page.locator('.mon-regions').count(),0);
 await page.click('[data-mon="map"]');
 await page.evaluate(()=>{
  data.tailscale.peers[0].HostName='<img src=broken>';
  data.tailscale.peers[0].Active=null;
  panelMonitor.tick();
 });
 assert.equal(await page.locator('#mon-body img').count(),0);
 assert.match(await page.locator('#mon-body').innerText(),/Unknown path/);
 await page.evaluate(()=>showUnavailable('offline'));
 assert.ok(await page.locator('#mon-run').isDisabled());
 assert.ok(await page.locator('#mon-save').isDisabled());
});

test('reject stale network reply after account switch',async t=>{
 const {page,fixture:state}=await fixture(t,1200,'en');
 let release;
 state.delay=new Promise(r=>release=r);
 const wait=page.waitForRequest(r=>r.url().endsWith('/monitor/check'));
 await page.click('#mon-run');await wait;
 state.epoch='second';
 await page.evaluate(()=>refresh());
 const reply=page.waitForResponse(r=>r.url().endsWith('/monitor/check'));
 release();await reply;
 await page.click('[data-mon="checks"]');
 assert.equal(await page.locator('.mon-regions').count(),0);
 assert.doesNotMatch(await page.locator('#mon-notice').innerText(),/IPv6/);
});

test('duplicate ZeroTier paths are informational and IPv4 success stays visible',async t=>{
 const {page,fixture:state}=await fixture(t,390,'ru');
 state.control6='unreachable';
 for(const r of state.snap.data.routing.routes){
  if(r.issues.length)r.issues=['overlay-overlap'];
  if(r.source==='peer')r.installed=true;
 }
 await page.click('#mon-run');
 await page.locator('.mon-regions').waitFor();
 assert.doesNotMatch(await page.locator('#mon-notice').innerText(),/IPv6|пересечен|LAN/i);
 assert.match(await page.locator('#mon-body').innerText(),/Нет пути/);
 await page.click('[data-mon="routes"]');
 assert.match(await page.locator('#mon-body').innerText(),/в ZeroTier — 1/);
 await page.check('#mon-overlap');
 assert.equal(await page.locator('.mon-row:not(.mon-heading)').count(),2);
});
