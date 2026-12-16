// This suite intercepts all requests. No router, SSH or real reboot is involved.
const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require('playwright');
const web=path.resolve(__dirname,'../web'),origin='http://router.test:8092';
const cancel='#confirm .dialog-actions [value=cancel]';
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL})});
after(async()=>{await browser?.close()});

async function fixture(t,width=1280,lang='ru'){
 const page=await browser.newPage({viewport:{width,height:780},colorScheme:width===320?'dark':'light'});
 page.setDefaultTimeout(6000);
 const errors=[],state={plans:[],applies:[],cancels:[],polls:0};
 page.on('pageerror',err=>errors.push(err.message));
 t.after(async()=>{await page.context().close();assert.deepEqual(errors,[])});
 await page.context().route('**/*',async r=>{
  const req=r.request(),u=new URL(req.url()),send=(json,status=200)=>r.fulfill({json,status});
  if(u.origin!==origin){errors.push(u.origin);return r.abort()}
  if(u.pathname==='/')return r.fulfill({path:path.join(web,'index.html'),headers:{'Content-Security-Policy':"default-src 'self'; style-src 'self' 'unsafe-inline'"}});
  if(u.pathname.startsWith('/static/'))return r.fulfill({path:path.join(web,u.pathname.slice(8))});
  if(u.pathname.startsWith('/api/actions/')){
   assert.equal(req.method(),'POST');
   assert.equal(req.headers()['x-csrf-token'],'fixture');
  }else assert.equal(req.method(),'GET');
  switch(u.pathname){
   case '/api/session':return send({configured:true,authenticated:true,version:'1.14.4',user:'fixture',csrf:'fixture'});
   case '/api/dashboard':return send({panel_version:'1.14.4',config:{auth_source:'Local',tun:'opkgtun0',port:8092},system:{uptime:300},metrics:{rx_bytes:12000,tx_bytes:3000},
    tailscale:{monitor_epoch:'first',backend_state:'Running',online:true,version:'1.106.6',health:[],prefs:{RouteAll:true,ControlURL:'https://controller.test'},self:{ID:'self',HostName:'Router'},peers:[]},devices:{},jobs:[]});
   case '/api/update-notices':return send({client:{status:'ok'},panel:{status:'ok'}});
   case '/api/monitor':return send({history:[],alerts:[]});
   case '/api/actions/plan':
    state.plans.push(req.postDataJSON());
    return send({id:'review'+state.plans.length,action:'router_reboot',changes:[],commands:[['ndmc','-c','system reboot']],
     message:'На время перезагрузки роутера пропадёт доступ к интернету, локальной сети и VPN. Связь с панелью прервётся.'});
   case '/api/actions/cancel':state.cancels.push(req.postDataJSON());return send({ok:true});
   case '/api/actions/apply':
    state.applies.push(req.postDataJSON());
    if(state.lost==='apply')return r.abort('failed');
    return send({id:'operation'});
   case '/api/jobs/operation':
    state.polls++;
    if(state.lost==='poll'&&state.polls>1)return r.abort('failed');
    return send({state:state.polls===1?'running':'done',label:'Перезагрузка роутера',log:[{at:100,text:'Перезагрузка роутера'}],
     result:state.polls===1?undefined:{message:'Команда перезагрузки отправлена. Дождитесь восстановления связи с роутером.'}});
   default:errors.push(u.pathname);return send({},404);
  }
 });
 await page.goto(origin+'/?lang='+lang+'#overview');
 await page.locator('#main h1').first().waitFor();
 return {page,state};
}

async function review(page){
 await page.click('#theme');
 await page.click('#router-reboot');
 await page.locator('#confirm[open]').waitFor();
 assert.equal(await page.locator(cancel).evaluate(button=>button===document.activeElement),true);
 assert.equal(await page.isVisible('#appearance'),false);
}
for(const [width,lang] of [[1280,'ru'],[320,'en']]){
 test('router menu and safe reboot cancellation at '+width,async t=>{
  const {page,state}=await fixture(t,width,lang);
  await page.click('#theme');
  assert.equal(await page.getAttribute('#appearance-close','data-ui-icon'),'settings');
  assert.doesNotMatch(await page.innerText('#appearance'),/[×✕]/);
  assert.deepEqual(await page.locator('#appearance a').evaluateAll(nodes=>nodes.map(a=>a.href)),[
   'http://router.test/diagnostics/general/log','http://router.test/webcli','http://router.test/app/webshell'
  ]);
  assert.ok(await page.locator('#appearance').evaluate(el=>el.scrollWidth<=el.clientWidth+1));
  await page.click('#appearance-close');
  await review(page);
  assert.equal(await page.innerText('#confirm-title'),lang==='en'?'Reboot the router?':'Перезагрузить роутер?');
  assert.match(await page.innerText('#confirm-description'),lang==='en'?/Internet, LAN and VPN/:/интернету, локальной сети и VPN/);
  assert.equal(await page.innerText('#confirm-apply'),lang==='en'?'Reboot router':'Перезагрузить роутер');
  assert.equal(await page.textContent('#confirm-changes'),'');
  assert.equal(await page.textContent('#confirm-commands'),'ndmc -c system reboot');
  assert.ok(await page.locator('#confirm').evaluate(el=>el.scrollWidth<=el.clientWidth+1));
  const cancelled=page.waitForResponse(origin+'/api/actions/cancel');
  await page.keyboard.press(lang==='en'?'Escape':'Enter');
  await cancelled;
  assert.deepEqual(state.plans,[{action:'router_reboot',params:{}}]);
  assert.deepEqual(state.cancels,[{plan_id:'review1'}]);
  assert.deepEqual(state.applies,[]);
 });
}

for(const lost of ['','apply','poll']){
 test('single confirmed reboot, '+(lost?'lost '+lost+' response':'command accepted'),async t=>{
  const {page,state}=await fixture(t,390,'en');
  state.lost=lost;
  await review(page);
  await page.locator('#confirm-apply').evaluate(button=>{button.click();button.click()});
  if(lost==='apply'){
   await page.locator('#confirm-error').filter({hasText:/Result not yet available/}).waitFor();
   assert.match(await page.innerText('#confirm-error'),/Check its status before trying again/);
   assert.equal(await page.isVisible('#confirm-apply'),false);
   assert.equal(await page.innerText(cancel),'Close');
   await page.click(cancel);
  }else{
   await page.locator('#job-result').filter({hasText:lost?/Check its status before trying again/:/Reboot command sent/}).waitFor();
   assert.equal(await page.innerText('#job-title'),'Router reboot');
   assert.equal(await page.innerText('#job-state'),lost?'Result not yet available':'Reboot');
   assert.match(await page.innerText('#job-output'),/Router reboot/);
   await page.click('#job-close');
  }
  await page.click('#theme');
  await page.click('#router-reboot');
  await page.locator('#toasts').filter({hasText:/Reboot already requested/}).waitFor();
  assert.equal(state.polls,lost==='apply'?0:2);
  assert.equal(state.plans.length,1);
  assert.deepEqual(state.applies,[{plan_id:'review1'}]);
  assert.deepEqual(state.cancels,[]);
 });
}
