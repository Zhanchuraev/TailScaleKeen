const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const os=require('node:os');
const fs=require('node:fs/promises');
const {execFileSync}=require('node:child_process');
const {chromium}=require('playwright');
const web=path.resolve(__dirname,'../web'),origin='http://routing.test';
let browser,dir;
before(async()=>{
 dir=await fs.mkdtemp(path.join(os.tmpdir(),'routing-fixtures-'));
 execFileSync('go',['test','-count=1','routing_types.go','routing_view.go','routing_fixture_test.go'],{
  cwd:path.dirname(web),env:{...process.env,TSK_ROUTING_FIXTURES:dir}
 });
 browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL});
});
after(async()=>{await browser?.close();if(dir)await fs.rm(dir,{recursive:true,force:true})});

async function fixture(t,width,lang){
 const page=await browser.newPage({viewport:{width,height:960},colorScheme:width===375?'dark':'light'});
 page.setDefaultTimeout(5000);
 const errors=[],plans=[],state={plans,kind:'',epoch:'first',delay:null};
 page.on('pageerror',err=>errors.push(err.message));
 t.after(async()=>{await page.context().close();assert.deepEqual(errors,[])});
 await page.route('**/*',async r=>{
  const req=r.request(),u=new URL(req.url()),send=(json,status=200)=>r.fulfill({json,status});
  if(u.origin!==origin){errors.push(u.origin);return r.abort()}
  if(u.pathname==='/')return r.fulfill({path:path.join(web,'index.html'),headers:{'Content-Security-Policy':"default-src 'self'; style-src 'self' 'unsafe-inline'"}});
  if(u.pathname.startsWith('/static/'))return r.fulfill({path:path.join(web,u.pathname.slice(8))});
  switch(u.pathname){
   case '/api/session':return send({configured:true,authenticated:true,version:'1.13.0',user:'fixture',csrf:'fixture'});
   case '/api/dashboard':return send({panel_version:'1.13.0',config:{auth_source:'Local',tun:'opkgtun0',port:8092},system:{uptime:300},metrics:{rx_bytes:12000,tx_bytes:3000},
    tailscale:{monitor_epoch:'first',backend_state:'Running',online:true,version:'1.106.6',health:[],prefs:{RouteAll:true,ControlURL:'https://controller.test'},self:{ID:'self',HostName:'Router'},peers:[]},devices:{},jobs:[]});
   case '/api/monitor':return send({epoch:'first',sample:{at:1,data:{routing:{complete:true,routes:[]}}}});
   case '/api/update-notices':return send({client:{status:'ok'},panel:{status:'ok'}});
   case '/api/routing':{
    const q=u.searchParams,kind=state.kind||q.get('mode')||'map';
    if(q.get('lang')!==lang||req.method()!=='GET')errors.push(u.search);
    if(kind==='error')return send({error:'Invalid remote subnet'},400);
    if(state.delay)await state.delay;
    return send({epoch:state.epoch,html:await fs.readFile(path.join(dir,lang+'-'+kind+'.html'),'utf8')});
   }
   case '/api/actions/plan':
    plans.push(req.postDataJSON());assert.equal(req.headers()['x-csrf-token'],'fixture');
    return send({id:'review',action:'routing',changes:[{name:'routes',before:[],after:['10.0.0.0/24']}],commands:[],message:'Review'});
   default:errors.push(u.pathname);return send({},404);
  }
 });
 await page.goto(origin+'/?lang='+lang+'#routing');
 await page.locator('#routing-map').waitFor();
 return {page,state};
}
const submit=(page,m)=>page.locator('#routing-'+m+' button[type=submit]').click();
async function fillVia(page){
 await page.fill('#routing-via [name=local]','192.168.10.0/24');
 await page.fill('#routing-via [name=site]','7');
 await page.fill('#routing-via [name=host]','192.168.10.25');
}
for(const [width,lang] of [[1440,'ru'],[375,'en'],[320,'ru']]){
 test('Go route map, filtering, 4via6 and review at '+width,async t=>{
  const {page,state}=await fixture(t,width,lang);
  assert.equal(await page.locator('[data-prefix]:visible').count(),3);
  await page.fill('#routing-filter','north');
  assert.equal(await page.locator('[data-prefix]:visible').count(),1);
  await page.fill('#routing-filter','');
  await fillVia(page);await submit(page,'via');
  await page.locator('#routing-review').waitFor();
  assert.match(await page.innerText('#routing-result'),/fd7a:115c:a1e0:b1a:0:7:c0a8:a19/);
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1), 'horizontal overflow');
  if(process.env.TSK_PREVIEWS){
   await page.evaluate(()=>scrollTo(0,0));
   await page.screenshot({path:path.join(process.env.TSK_PREVIEWS,'routing-'+width+'.png'),fullPage:true});
  }
  assert.equal(state.plans.length,0);
  await page.click('#routing-review');
  await page.locator('#confirm[open]').waitFor();
  assert.deepEqual(state.plans,[{action:'routing',params:{mode:'via',site:'7',host:'192.168.10.25',local:'192.168.10.0/24',remote:'',ha:'',revision:'a'.repeat(64)}}]);
 });
}
test('duplicate needs explicit same-site confirmation and another preview',async t=>{
 const {page,state}=await fixture(t,860,'ru');
 await fillVia(page);state.kind='conflict';await submit(page,'via');
 await page.locator('#routing-ha').waitFor();
 assert.equal(await page.locator('#routing-review').count(),0);
 await page.locator('#routing-ha').click();
 state.kind='backup';await submit(page,'via');await page.locator('#routing-review').waitFor();
 await page.click('#routing-review');
 await page.locator('#confirm[open]').waitFor();
 assert.equal(state.plans[0].params.ha,'1');
});
test('site preview preserves both drafts, invalidates on edit, rejects wrong profile',async t=>{
 const {page,state}=await fixture(t,900,'en');
 await fillVia(page);
 await page.fill('#routing-site [name=local]','192.168.10.0/24');
 const remote=page.locator('#routing-site [name=remote]');
 await remote.fill('10.10.20.0/24');
 await submit(page,'site');await page.locator('#routing-review').waitFor();
 assert.equal(await page.inputValue('#routing-via [name=site]'),'7');
 await remote.fill('10.10.21.0/24');
 assert.equal(await page.locator('#routing-review').count(),0);
 state.kind='error';await submit(page,'site');await page.locator('#routing-error').waitFor();
 assert.equal(await remote.inputValue(),'10.10.21.0/24');
 state.kind='site';state.epoch='different';
 await submit(page,'site');await page.locator('#routing-error').waitFor();
 assert.equal(await page.locator('#routing-review').count(),0);
 assert.equal(state.plans.length,0);
});
