const {before,after,test}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require('playwright');
const web=path.resolve(__dirname,'../web'),origin='http://cli-tools.test';
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL});});
after(async()=>{await browser?.close();});

async function fixture(t,width,lang){
 const page=await browser.newPage({viewport:{width,height:840}});
 page.setDefaultTimeout(5000);
 const errors=[],calls=[];
 page.on('pageerror',e=>errors.push(e.message));
 t.after(async()=>{await page.context().close();assert.deepEqual(errors,[]);});
 await page.route('**/*',async route=>{
  const request=route.request(),u=new URL(request.url()),send=(data,status=200)=>route.fulfill({json:data,status});
  if(u.origin!==origin)return route.abort();
  if(u.pathname==='/')return route.fulfill({path:path.join(web,'index.html')});
  if(u.pathname.startsWith('/static/'))return route.fulfill({path:path.join(web,u.pathname.slice(8))});
  switch(u.pathname){
   case '/api/session':return send({configured:true,authenticated:true,version:'1.2.0',user:'router',csrf:'fixture'});
   case '/api/dashboard':return send({
     panel_version:'1.2.0',config:{auth_source:'Local',tun:'opkgtun0',port:8092},system:{},
     tailscale:{backend_state:'Running',online:true,version:'1.106.5',health:[],prefs:{},self:{ID:'self'},peers:[
      {ID:'peer',HostName:'Device <img onerror=alert()>',OS:'Linux',Online:true,TailscaleIPs:['100.64.0.12'],ExitNodeOption:true}]},
      devices:{peer:{notes:'',revision:1}},jobs:[]});
   case '/api/client-tools':{
    assert.equal(request.method(),'POST');
    assert.equal(request.headers()['x-csrf-token'],'fixture');
    const req=request.postDataJSON();calls.push(req);
    if(req.kind==='dns')return send({state:'ok',accept_dns:false,magic:true,suffix:'fictional.example.net',name:'router.fictional.example.net',resolvers:['https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.org:443','100.64.0.1'],split_count:2,split:[{domain:'a.example.org',internal:true},{domain:'longaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.org',resolvers:['100.64.0.1']}]});
    if(req.kind==='suggest')return send({state:'ok',id:'peer'});
    if(req.kind==='icmp')return send({state:'ok',target:req.target,ICMP:{state:'ok',ms:1.9}});
    return send({state:'ok',target:req.target,host:'cloud.fictional.example.net',disco:{state:'ok',ms:3.74,path:'derp',region:229},TSMP:{state:'ok',ms:8},ICMP:{state:'no-reply'},peerapi:{state:'ok',ms:13.9},A:{state:'ok',answers:['100.64.0.12'],ttl:30,matches:true},AAAA:{state:'ok',answers:['fd7a:115c:a1e0:1234:3333:4444:5555:7777'],ttl:30,matches:false}});
   }
   case '/api/update-notices':return send({client:{status:'ok'},panel:{status:'ok'}});
   case '/api/egress':return send({choices:[{id:'system',label:'System',available:true}],current:{target:'system',label:'System'}});
   case '/api/actions/plan':calls.push(request.postDataJSON());return send({id:'suggested',changes:[],commands:[]});
   case '/api/actions/apply':throw Error('Unexpected change');
   default:return send({},404);
  }
 });
 return {page,calls,url:origin+'/?lang='+lang+'#'};
}

async function checkWidth(page){
 const overflow=await page.evaluate(()=>[document.documentElement.scrollWidth-innerWidth,
  ...[...document.querySelectorAll('#client-peer-state,#client-dns-state,#traffic-chart')].map(e=>e.scrollWidth-e.clientWidth)]);
 assert.ok(overflow.every(n=>n<2),JSON.stringify(overflow));
}

for(const [width,lang] of [[320,'ru'],[390,'en'],[1024,'en'],[1490,'ru']]){
 test(`peer checks, DNS and exit suggestion at ${width} px`,async t=>{
  const {page,calls,url}=await fixture(t,width,lang);
  await page.goto(url+'diagnostics');
  await page.locator('#client-dns-check').click();
  await page.locator('#client-dns-state details summary').click();
  await page.locator('#ping-form select[name=kind]').selectOption('summary');
  await page.locator('#ping-form button[type=submit]').click();
  await page.locator('#client-peer-state dl').waitFor();
  assert.match(await page.locator('#client-peer-state').textContent(),/DERP 229/);
  assert.match(await page.locator('#client-dns-state').textContent(),/100\.64\.0\.1/);
  assert.equal(await page.locator('#client-dns-state img').count(),0);
  assert.deepEqual(calls,[{kind:'dns'},{kind:'summary',id:'peer',target:'100.64.0.12'}]);
  await checkWidth(page);
  await page.locator('#ping-form select[name=kind]').selectOption('icmp');
  assert.equal((await page.locator('#client-peer-state').textContent()).trim(),'');
  await page.locator('#ping-form button[type=submit]').click();
  await page.locator('#client-peer-state dl').waitFor();
  assert.doesNotMatch(await page.locator('#client-peer-state').textContent(),/DERP/);
  await page.goto(url+'exit');
  await page.locator('#client-suggest>button').click();
  await page.locator('[data-suggestion]').waitFor();
  assert.equal(await page.locator('#client-suggest img').count(),0);
  assert.equal(calls.filter(r=>r.action).length,0);
  const check=page.waitForRequest(r=>r.url().endsWith('/api/actions/plan'));
  await page.locator('[data-suggestion]').click();
  assert.equal((await check).postDataJSON().params.exit_node,'peer');
  await page.locator('#confirm[open]').waitFor();
 });

 test(`traffic uses real counter deltas and resets at ${width} px`,async t=>{
  const {page,url}=await fixture(t,width,lang);
  await page.goto(url+'overview');
  await page.locator('#traffic-chart').waitFor();
  const test = await page.evaluate(()=>{
   let t=1000;
   Object.defineProperty(performance,'now',{value:()=>t,configurable:true});
   const data={tailscale:{self:{ID:'router'},backend_state:'Running'},metrics:{rx_bytes:1000,tx_bytes:3000},system:{uptime:200},config:{tun:'opkgtun0'}};
   const sample=(rx,tx,gap=5000)=>{
    t+=gap;
    data.metrics.rx_bytes+=rx;
    data.metrics.tx_bytes+=tx;
    sampleTraffic(data);
    return document.querySelector('#traffic-chart svg')!==null;
   };
   resetTraffic();
   if(sample(1,1))return 'initial';
   if(sample(23,33,90))return 'burst';
   if(!sample(3000,4000))return 'two samples';
   if(sample(5000,5000,16000))return 'gap';
   if(!sample(5000,5000))return 'resume';
   if(sample(-500,2))return 'counter drop';
   if(!sample(5000,5000))return 'resume';
   data.system.uptime=5;
   if(sample(10,11))return 'reboot';
   if(!sample(5000,5000))return 'resume';
   data.tailscale.self.ID='second';
   if(sample(10,11))return 'identity';
   data.tailscale.backend_state='Stopped';
   if(sample(1,1))return 'stopped';
   data.tailscale.backend_state='Running';
   if(sample(1,1))return 'after stop';
   if(!sample(0,0))return 'zero traffic';
   for(let i=0;i<30;i++)sample(Math.round(65000000+Math.sin(i)*48000000),Math.round(22000000+Math.sin(i*1.6)*20000000));
   document.documentElement.dataset.theme=innerWidth>1430?'dark':'light';
   const range=document.querySelector('.traffic-line').getAttribute('d');
   if (!range.startsWith('M0.0 ') || range.split(' L').length!==13)return 'incorrect interval '+range;
   return 'ok';
  });
  assert.equal(test,'ok');
  const chart=page.locator('#traffic-chart');
  await checkWidth(page);
  assert.match(await chart.locator('.traffic-legend.traffic-rx').innerText(),/53 (Мбит\/с|Mbit\/s)/);
  assert.match(await chart.locator('.traffic-legend.traffic-tx').innerText(),/56[.,]4 (Мбит\/с|Mbit\/s)/);
  await page.evaluate(()=>resetTraffic());
  assert.equal(await chart.locator('svg').count(),0);
 });
}
