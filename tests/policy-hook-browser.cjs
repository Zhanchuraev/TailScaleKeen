// Isolated browser. Every request is fulfilled locally, including apply and rollback.
const {test,before,after}=require('node:test');
const assert=require('node:assert/strict');
const path=require('node:path');
const {chromium}=require('playwright');
const web=path.resolve(__dirname,'../web'),origin='http://policy-hook.test',version='1.19.3';
const risk={state:'risk',can_fix:true,can_restore:false,revision:'a'.repeat(64),wait_seconds:30};
const repaired={state:'repaired',can_fix:false,can_restore:true,revision:'b'.repeat(64),wait_seconds:0};
let browser;
before(async()=>{browser=await chromium.launch({channel:process.env.TSK_CHROMIUM_CHANNEL})});
after(async()=>{await browser?.close()});

async function fixture(t,lang,hook=risk){
 const width=lang==='ru'?320:1366;
 const page=await browser.newPage({viewport:{width,height:820},colorScheme:width===320?'dark':'light'});
 const errors=[],ctx={page,hook,plans:[],applies:[],cancels:[],checks:0};
 page.setDefaultTimeout(5000);
 page.on('pageerror',err=>errors.push(err.message));
 t.after(async()=>{await page.context().close();assert.deepEqual(errors,[])});
 await page.route('**/*',r=>{
  const req=r.request(),url=new URL(req.url()),send=(json,status=200)=>r.fulfill({json,status});
  if(url.origin!==origin){errors.push(url.origin);return r.abort()}
  if(url.pathname.startsWith('/api/actions/')){
   assert.equal(req.method(),'POST');
   assert.equal(req.headers()['x-csrf-token'],'fixture');
  }else assert.equal(req.method(),'GET');
  if(url.pathname==='/')return r.fulfill({path:path.join(web,'index.html')});
  if(url.pathname.startsWith('/static/'))return r.fulfill({path:path.join(web,url.pathname.slice(8))});
  switch(url.pathname){
   case '/api/session':return send({configured:true,authenticated:true,user:'fixture',csrf:'fixture',version});
   case '/api/dashboard':return send({
    panel_version:version,config:{auth_source:'Local',tun:'opkgtun0',port:8092},devices:{},jobs:[],system:{},
    tailscale:{backend_state:'Running',online:true,version:'1.106.6',health:[],prefs:{},self:{ID:'self',HostName:'Router'},peers:[]},
    policy_hook:ctx.hook
   });
   case '/api/update-notices':return send({client:{status:'ok'},panel:{status:'ok'}});
   case '/api/policy-hook':ctx.checks++;return ctx.fail?send({error:'Unavailable'},503):send(ctx.hook);
   case '/api/actions/plan':{
    const body=req.postDataJSON();ctx.plans.push(body);
    const fix=body.action==='policy-hook-fix';
    const message=fix?'Панель сохранит копию обработчика 95 и заменит перезапуск S07 быстрой проверкой правил при следующем событии сети.':
     'Вернётся исходный обработчик 95. Ожидание Exit Node может снова задерживать обновление правил сети.';
    return send({id:'review'+ctx.plans.length,action:body.action,commands:[],message,
     changes:ctx.incomplete?[]:[{name:'Обновление правил сети',before:fix?'Перезапуск S07':'Быстрая проверка',after:fix?'Быстрая проверка':'Перезапуск S07'}]});
   }
   case '/api/actions/cancel':ctx.cancels.push(req.postDataJSON());return send({});
   case '/api/actions/apply':
    ctx.applies.push(req.postDataJSON());
    if(ctx.stale)return send({error:'Состояние обработчика изменилось. Повторите проверку.'},409);
    ctx.hook=ctx.plans.at(-1).action==='policy-hook-fix'?repaired:risk;
    return send({id:'job'});
   case '/api/jobs/job':{
    const label=ctx.plans.at(-1).action==='policy-hook-fix'?'Исправить обработчик':'Восстановить из копии';
    const job={label,log:[{text:label,at:1}]};
    return send(ctx.running?{...job,state:'running'}:{...job,state:'done',result:ctx.hook});
   }
   default:errors.push(url.pathname);return send({},404);
  }
 });
 await page.goto(origin+'/?lang='+lang+'#overview');
 await page.locator('#main h1').waitFor();
 ctx.action=page.locator('#policy-hook-action');
 ctx.result=page.locator('#policy-hook-result');
 ctx.recheck=async()=>{
  const n=ctx.checks;
  await page.click('#check-policy-hook');
  await page.locator('#check-policy-hook:enabled').waitFor();
  assert.equal(ctx.checks,n+1);
 };
 return ctx;
}

for(const lang of ['ru','en'])test('Review, cancel, repair and restore in '+lang,async t=>{
 const ctx=await fixture(t,lang),{page,action,result}=ctx;
 await page.click('#policy-hook-warning a');
 await action.waitFor();
 assert.match(await result.innerText(),/30/);
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
 assert.equal(ctx.plans.length,0);
 assert.equal(ctx.checks,0);
 if(process.env.TSK_PREVIEWS)await page.locator('#policy-hook').screenshot({path:path.join(process.env.TSK_PREVIEWS,'policy-hook-'+lang+'.png')});
 await action.click();
 await page.locator('#confirm[open]').waitFor();
 assert.equal(ctx.applies.length,0);
 const cancel=page.waitForResponse('**/api/actions/cancel'),read=page.waitForResponse('**/api/policy-hook');
 const revised={...risk,revision:'c'.repeat(64),wait_seconds:45};
 ctx.hook=revised;
 await page.keyboard.press('Escape');
 await Promise.all([cancel,read]);
 await result.filter({hasText:'45'}).waitFor();
 assert.deepEqual(ctx.cancels,[{plan_id:'review1'}]);
 for(const [name,hook,next] of [['policy-hook-fix',revised,/Восстановить|Restore/],['policy-hook-restore',repaired,/Исправить|Repair/]]){
  await action.click();
  await page.locator('#confirm[open]').waitFor();
  assert.deepEqual(ctx.plans.at(-1),{action:name,params:{hook_revision:hook.revision}});
  if(lang==='en')assert.doesNotMatch(await page.innerText('#policy-hook')+await page.innerText('#confirm'),/[а-яё]/i);
  await page.click('#confirm-apply');
  await page.locator('#job-state.good').waitFor();
  assert.match(await page.innerText('#job-result'),name==='policy-hook-fix'?/без ожидания|without waiting/:/S07/);
  assert.doesNotMatch(await page.innerText('#job-dialog'),/revision|can_restore|can_fix|\[object Object\]|[a-f0-9]{64}/);
  if(lang==='en')assert.doesNotMatch(await page.innerText('#job-dialog'),/[а-яё]/i);
  await page.click('#job-close');
  await action.filter({hasText:next}).waitFor();
  assert.deepEqual(ctx.applies.at(-1),{plan_id:'review'+ctx.plans.length});
 }
 assert.equal(ctx.applies.length,2);
});

test('Search, manual checks and unsupported states never write',async t=>{
 const ctx=await fixture(t,'en',{state:'clear'}),{page,action,result}=ctx;
 assert.equal(await page.locator('#policy-hook-warning').count(),0);
 await page.click('#settings-search-open');
 await page.fill('#settings-search-input','netfilter S07');
 await page.keyboard.press('Enter');
 await page.locator('#policy-hook.search-target').waitFor();
 assert.match(await result.innerText(),/No hook/);
 for(const [hook,text] of [
  [{state:'protected'},/without waiting/],
  [{...risk,can_fix:false},/manual review/],
  [{...risk,revision:''},/manual review/],
  [{...repaired,state:'changed'},/disabled.*95.*S07/],
  [{...risk,state:'unknown'},/could not be verified/]
 ]){
  ctx.hook=hook;await ctx.recheck();
  assert.match(await result.innerText(),text);
  assert.equal(await action.isVisible(),false);
 }
 ctx.hook=risk;await ctx.recheck();
 assert.equal(await action.isVisible(),true);
 ctx.fail=true;await ctx.recheck();
 assert.equal(await action.isVisible(),false);
 assert.deepEqual(ctx.plans,[]);
 assert.deepEqual(ctx.applies,[]);
});

test('An incomplete preview cannot be applied',async t=>{
 const ctx=await fixture(t,'ru'),{page,action}=ctx;
 ctx.incomplete=true;
 await page.click('#policy-hook-warning a');
 const cancel=page.waitForResponse('**/api/actions/cancel');
 await action.click();await cancel;
 assert.equal(await page.isVisible('#confirm'),false);
 assert.deepEqual(ctx.applies,[]);
});

test('A stale confirmation is not retried and the hook is checked again',async t=>{
 const ctx=await fixture(t,'en'),{page,action,result}=ctx;
 await page.click('#policy-hook-warning a');
 await action.click();
 await page.locator('#confirm[open]').waitFor();
 ctx.stale=true;ctx.hook={state:'changed'};
 await page.click('#confirm-apply');
 await page.locator('#confirm-error').filter({hasText:'The hook has changed'}).waitFor();
 assert.equal(await page.isVisible('#confirm-apply'),false);
 await page.keyboard.press('Escape');
 await result.filter({hasText:'disabled'}).waitFor();
 assert.equal(ctx.checks,1);
 assert.equal(await action.isVisible(),false);
 assert.deepEqual(ctx.applies,[{plan_id:'review1'}]);
});

test('Closing the job dialog early still refreshes the hook after completion',async t=>{
 const ctx=await fixture(t,'ru'),{page,action}=ctx;
 ctx.running=true;
 await page.click('#policy-hook-warning a');
 await action.click();
 await page.click('#confirm-apply');
 await page.locator('#job-state').filter({hasText:'Выполняется'}).waitFor();
 await page.click('#job-close');
 const poll=page.waitForResponse('**/api/jobs/job');
 ctx.running=false;
 await poll;
 await action.filter({hasText:'Восстановить'}).waitFor();
 assert.deepEqual(ctx.applies,[{plan_id:'review1'}]);
});
