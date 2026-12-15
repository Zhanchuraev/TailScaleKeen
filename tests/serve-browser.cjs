const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const {chromium}=require('playwright');
const path=require('node:path');
const web=path.resolve(__dirname,'../web'),origin='http://router.test';
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL});});
after(async()=>{await browser?.close();});

async function fixture(t,lang='en',options={}){
 const page=await browser.newPage({viewport:{width:1440,height:910}});
 page.setDefaultTimeout(5000);
 const errors=[],plans=[],applied=[];
 const router={service:'',protocol:'http',port:8081,path:'/files/',address:'http://router.example.test:8081/files/',target:'http://127.0.0.1:8000',editable:true};
 const named={...router,service:'svc:docs',port:80,address:'http://docs.example.test/files/'};
 const state={supported:true,services_supported:true,https_supported:true,tagged:true,dns_name:'router.example.test',magic_dns_suffix:'example.test',
  revision:'v1',warnings:[],rules:[router,{...router,port:8443,protocol:'https',address:'https://router.example.test:8443/',editable:false,public:true,reason:'Funnel'},named],
  services:[{service:'svc:docs',advertised:true,approved:false,editable:true}],...options};
 page.on('pageerror',e=>errors.push(e.message));
 t.after(async()=>{await page.context().close();assert.deepEqual(errors,[]);});
 await page.route('**/*',async route=>{
  const r=route.request(),url=new URL(r.url()),p=url.pathname;
  if(url.origin!==origin)return route.abort();
  if(p==='/')return route.fulfill({path:path.join(web,'index.html')});
  if(p.startsWith('/static/'))return route.fulfill({path:path.join(web,p.slice(8))});
  const json=obj=>route.fulfill({json:obj});
  if(p==='/api/session')return json({configured:true,authenticated:true,csrf:'test',version:'1.10.0'});
  if(p==='/api/update-notices')return json({client:{status:'ok'},panel:{status:'ok'}});
  if(p==='/api/dashboard')return json({panel_version:'1.10.0',config:{port:8092,tun:'opkgtun0'},system:{architecture:'aarch64',uptime:3662},jobs:[],
   tailscale:{online:true,backend_state:'Running',version:'1.106.6',health:[],self:{HostName:'Router',TailscaleIPs:['100.64.1.1']},prefs:{ControlURL:'https://controlplane.tailscale.com'},peers:[]}});
  if(p==='/api/serve'){
   if(state.fail){state.fail=false;return route.fulfill({status:503,json:{error:'No response'}});}
   return json(state);
  }
  if(p==='/api/actions/plan'){
   assert.equal(r.headers()['x-csrf-token'],'test');
   plans.push(r.postDataJSON());
   return json({id:'review',changes:[{name:'HTTP',before:'',after:'8080'}],commands:[['tailscale','serve','--bg']],message:'Review'});
  }
  if(p==='/api/actions/apply'){
   applied.push(r.postDataJSON());
   state.revision='v2';
   return json({id:'result'});
  }
  if(p==='/api/jobs/result')return json({label:'Serve',state:'done',log:[],result:{}});
  return json({});
 });
 await page.goto(origin+'/?lang='+lang+'#serve');
 return {page,state,plans,applied};
}
async function capture(page,file){
 if(process.env.TSK_REPORT)await page.screenshot({path:path.join(process.env.TSK_REPORT,file+'.png'),fullPage:true,animations:'disabled'});
}
test('router HTTP rule requires review, applies once and reloads the daemon revision',async t=>{
 const {page,plans,applied}=await fixture(t,'ru');
 await page.click('[data-serve=new]');
 await page.fill('[name=target]','8080');
 await page.fill('[name=path]','/docs/');
 assert.equal(await page.textContent('#serve-form output'),'http://router.example.test/docs/ → 127.0.0.1:8080');
 await capture(page,'serve');
 await page.click('#serve-form [type=submit]');
 await page.waitForSelector('#confirm[open]');
 assert.deepEqual(plans,[{action:'serve',params:{operation:'add',revision:'v1',service:'',port:80,protocol:'http',path:'/docs/',target:'8080'}}]);
 assert.deepEqual(applied,[]);
 await page.click('#confirm-apply');
 await page.waitForSelector('#serve-form',{state:'detached'});
 assert.deepEqual(applied,[{plan_id:'review'}]);
 await page.click('#job-close');
 assert.equal(await page.locator('[data-serve=edit]').count(),1);
 await page.click('[data-serve=edit]');
 assert.equal(await page.isDisabled('[name=port]'),true);
 await page.fill('[name=target]','9080');
 await page.click('#serve-form [type=submit]');
 await page.waitForSelector('#confirm[open]');
 assert.equal(plans[1].params.operation,'update');
 assert.equal(plans[1].params.revision,'v2');
 await page.keyboard.press('Escape');
 await page.click('[data-serve=cancel]');
 await page.click('[data-serve=remove]');
 await page.waitForSelector('#confirm[open]');
 assert.deepEqual(plans[2].params,{operation:'remove',revision:'v2',service:'',port:8081,protocol:'http',path:'/files/'});
 assert.equal(applied.length,1);
});
test('named services preserve scope and require drain before deleting the last path',async t=>{
 const {page,plans,applied}=await fixture(t);
 await page.click('[data-serve-tab=services]');
 await page.waitForSelector('[data-serve=drain]');
 assert.equal(await page.isDisabled('[data-serve=remove]'),true);
 await page.click('[data-serve=drain]');
 await page.waitForSelector('#confirm[open]');
 assert.deepEqual(plans[0].params,{operation:'drain',revision:'v1',service:'svc:docs'});
 await page.keyboard.press('Escape');
 await page.click('[data-serve=new]');
 await page.fill('[name=service]','photos');
 await page.selectOption('[name=protocol]','tcp');
 await page.fill('[name=port]','5000');
 await page.fill('[name=target]','5900');
 assert.equal(await page.isVisible('[name=path]'),false);
 for(const width of [320,390,800,1024,1440]){
  await page.setViewportSize({width,height:900});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'overflow '+width);
  if(width===390)await capture(page,'serve-mobile');
 }
 await page.click('#serve-form [type=submit]');
 await page.waitForSelector('#confirm[open]');
 assert.deepEqual(plans[1].params,{operation:'add',revision:'v1',service:'svc:photos',protocol:'tcp',port:5000,path:'',target:'5900'});
 assert.equal(applied.length,0);
});
test('retry, untagged node, unavailable TLS, empty and read-only views',async t=>{
 const {page,state}=await fixture(t,'en',{fail:true,tagged:false,https_supported:false,rules:[],services:[]});
 await page.click('[data-serve=reload]');
 await page.waitForSelector('.serve-empty');
 await page.click('[data-serve=new]');
 assert.equal(await page.isDisabled('[value=https]'),true);
 await page.click('[data-serve-tab=services]');
 assert.equal(await page.isDisabled('[data-serve=new]'),true);
 state.supported=false;
 state.warnings=['Serve unavailable'];
 await page.click('[data-serve=reload]');
 await page.waitForSelector('text=Serve unavailable');
 await page.click('[data-serve-tab=router]');
 assert.equal(await page.isDisabled('[data-serve=new]'),true);
 await page.click('#nav [data-page=overview]');
 await page.waitForSelector('#overview-state');
 await capture(page,'monitor');
});
