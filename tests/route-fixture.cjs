// Public route changes are tested without a live router or DNS traffic.
const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require('playwright');
const web=path.resolve(__dirname,'../web'),origin='http://selected-routes.test';
const form='#public-routes-form',enabled=form+' [name=enabled]',entries=form+' textarea';
const submit=form+' [type=submit]',manual='#routes-form textarea',accept='#accept-routes-form input';
const revision='1'.repeat(64);
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL})});
after(async()=>{await browser?.close()});

async function fixture(t,{width=1280,lang='en',version='1.17.0',overrides={},status=200,publish=false,catalog=false}={}){
 const page=await browser.newPage({viewport:{width,height:820}});
 page.setDefaultTimeout(5000);
 const state={network:'self',reads:0,egress:0,plans:[],applies:[],cancels:[],polls:0,status};
 const view={revision,input_revision:revision,enabled:false,entries:[],owned:[],accept:false,lan_required:false,
  drift:false,degraded:false,pending:false,...overrides};
 if(catalog)Object.assign(view,{live:view.owned,catalog:null,...overrides});
 const prefs={AdvertiseRoutes:['0.0.0.0/0','::/0','192.168.10.0/24',...(view.owned||[])],
  RouteAll:view.accept,NoSNAT:false,StatefulFiltering:false,ExitNodeID:''};
 const row='192.168.10.5 02:00:00:00:00:05';
 const extra=publish?{route_sources:true,lan_access_revision:revision,lan_access:{
   mode:'selected',devices:[row],bridges:['br0'],device_modes:{[row]:'manual'},
   grants:{[row]:['192.168.7.0/24']},subnets:['192.168.7.0/24']}}:{};
 if(catalog){
  extra.route_catalog=true;
  extra.list_realm=revision;
  view.reader_revision=revision;
  view.list_realm=revision;
  view.readers=[];
  const second='192.168.10.6 02:00:00:00:00:06';
  extra.lan_access.devices.push(second);
  extra.lan_access.grants[second]=['192.168.7.0/24'];
  extra.lan_access.device_modes[second]='manual';
 }
 const errors=[];
 page.on('pageerror',e=>errors.push(e.message));
 t.after(async()=>{await page.context().close();assert.deepEqual(errors,[])});
 await page.route('**/*',async r=>{
  const req=r.request(),url=new URL(req.url()),send=(json,status=200)=>r.fulfill({json,status});
  if(url.origin!==origin||url.pathname!=='/'&&url.search){errors.push(req.url());return r.abort()}
  if(url.pathname==='/')return r.fulfill({path:path.join(web,'index.html')});
  if(url.pathname.startsWith('/static/'))return r.fulfill({path:path.join(web,url.pathname.slice(8))});
  if(url.pathname.startsWith('/api/actions/')||['/api/list-access','/api/peer-lists'].includes(url.pathname)){
   assert.equal(req.method(),'POST');
   assert.equal(req.headers()['x-csrf-token'],'fixture');
  }else assert.equal(req.method(),'GET');
  switch(url.pathname){
   case '/api/session':return send({configured:true,authenticated:true,user:'fixture',csrf:'fixture',version});
   case '/api/dashboard':return send({...extra,panel_version:version,config:{auth_source:'Local',tun:'opkgtun8',port:8092},system:{},devices:{},jobs:[],
    tailscale:{backend_state:'Running',online:true,version:'1.106.6',health:[],self:{ID:state.network},prefs,peers:publish?['home','office'].map((ID,i)=>({ID,HostName:ID,TailscaleIPs:['100.64.0.'+(i+2)],Online:true})):[]}});
   case '/api/update-notices':return send({client:{status:'ok'},panel:{status:'ok'}});
   case '/api/egress':
    state.egress++;
    return send({current:{target:'system',label:'Как настроено в роутере'},choices:[
     {id:'system',label:'Как настроено в роутере',available:true},
     {id:'policy:wan',label:'Home WAN',kind:'policy',ipv6:false,available:true}]});
   case '/api/list-access':{
    const msg=req.postDataJSON();
    assert.equal(msg.revision,revision);
    state.readers=view.readers=msg.readers;
    return send({ok:true});
   }
   case '/api/peer-lists':{
    const msg=req.postDataJSON();
    assert.equal(msg.realm,revision);
    const k=msg.source==='home'?'a':'b';
    return send({lists:[{name:'Video <'+msg.source+'>',key:k.repeat(32),domains:['video.example'],routes:['8.8.8.8/32']}]});
   }
   case '/api/public-routes':
    state.reads++;
    if(state.blockRead)await state.blockRead;
    return send(view,state.status);
   case '/api/actions/plan':{
    const body=req.postDataJSON();
    state.plans.push(body);
    if(state.blockPlan)await state.blockPlan;
    if(state.stale)return send({error:'Настройки или профиль изменились. Обновите список маршрутов.'},409);
    const response={id:'review'+state.plans.length,commands:[],message:'OK',changes:[]};
    if(body.action==='public_routes'){
     const before=prefs.AdvertiseRoutes.filter(x=>!x.endsWith('/0'));
     const after=before.filter(x=>!view.owned.includes(x));
     if(body.params.enabled)after.push('1.1.1.1/32');
     response.message='Изменятся объявления IPv4. Адреса доменов обновляются автоматически. Один адрес могут использовать несколько сайтов. Проверьте одобрение и доступ на сервере.';
     response.changes=[
      {name:'Раздавать маршруты',before:view.enabled,after:body.params.enabled},
      {name:'Список адресов и доменов',before:view.entries,after:state.mismatch?['wrong.example.org']:body.params.entries},
      {name:'Объявляемые подсети',before,after}];
    }
    if(body.params.catalog){
     response.catalog=state.badCatalog?[]:body.params.catalog;
     response.changes.push({name:'Записи и списки',before:[],after:[]});
    }
    return send(response);
   }
   case '/api/actions/cancel':state.cancels.push(req.postDataJSON());return send({});
   case '/api/actions/apply':{
    state.applies.push(req.postDataJSON());
    const {action,params}=state.plans.at(-1);
    if(action==='public_routes'){
     prefs.AdvertiseRoutes=prefs.AdvertiseRoutes.filter(x=>!view.owned.includes(x));
     Object.assign(view,params,{revision:String(state.applies.length+1).repeat(64),owned:params.enabled?['1.1.1.1/32']:[]});
     prefs.AdvertiseRoutes.push(...view.owned);
     view.live=view.owned;
    }
    if(action==='egress')view.revision='9'.repeat(64);
    if(state.lost)return r.abort('failed');
    return send({id:'job'});
   }
   case '/api/jobs/job':
    state.polls++;
    return send({state:'done',label:'Раздавать маршруты',result:{saved:true}});
   default:errors.push(url.pathname);return send({},404);
  }
 });
 await page.goto(origin+'/?lang='+lang+(publish?'#publish':'#routes'));
 await page.locator(publish?form:'#routes-form').waitFor();
 if(version==='1.17.0')await page.locator('#public-content[aria-busy=false]').waitFor({state:'attached'});
 return {page,state,view,prefs};
}
async function fits(page){
 const overflow=await page.evaluate(()=>[document.documentElement.scrollWidth-innerWidth,
  ...[...document.querySelectorAll('#route-directions,#public-routes,#public-content,#egress-form,dialog[open]')].map(e=>e.scrollWidth-e.clientWidth)]);
 assert.ok(overflow.every(n=>n<2),JSON.stringify(overflow));
}
async function prepare(page,text='Docs.Example.Org.'){
 await page.fill(entries,text);
 await page.check(enabled);
 await page.click(submit);
}
async function review(page){
 await page.locator('#confirm[open]').waitFor();
}
async function apply(page){
 const refreshed=page.waitForResponse('**/api/public-routes');
 await page.locator('#confirm-apply').evaluate(button=>{button.click();button.click()});
 await refreshed;
 await page.locator(form).waitFor();
}

module.exports={test,assert,form,enabled,entries,submit,manual,accept,revision,fixture,fits,prepare,review,apply};
