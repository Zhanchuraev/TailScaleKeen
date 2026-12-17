const {test,assert,form,enabled,entries,submit,manual,accept,revision,fixture,fits,prepare,review,apply}=require('./route-fixture.cjs');
for(const [width,lang] of [[320,'ru'],[390,'en'],[1024,'en'],[1440,'ru']]){
 test('independent selected routes at '+width+' '+lang,async t=>{
  const {page,state,prefs}=await fixture(t,{width,lang});
  await page.locator('#egress-form').waitFor();
  assert.equal(await page.inputValue(entries),'');
  assert.equal(await page.inputValue(manual),'192.168.10.0/24');
  assert.equal(state.reads,1);
  assert.equal(state.egress,1);
  assert.equal(state.plans.length,0);
  assert.equal(await page.locator('#main [data-exit],#main [name=advertise_exit]').count(),0);
  assert.match(await page.innerText('#egress-section'),/Home WAN/);
  for(const theme of ['light','dark']){
   await page.evaluate(theme=>applyTheme(theme),theme);
   await fits(page);
  }
  await prepare(page);
  await review(page);
  assert.deepEqual(state.plans,[{action:'public_routes',params:{enabled:true,entries:['docs.example.org'],revision}}]);
  assert.match(await page.innerText('#confirm'),/1\.1\.1\.1\/32/);
  if(lang==='en')assert.doesNotMatch(await page.innerText('#main')+await page.innerText('#confirm'),/[а-яё]/i);
  await fits(page);
  await apply(page);
  await page.keyboard.press('Escape');
  assert.equal(state.applies.length,1);
  assert.equal(state.reads,2);
  assert.equal(await page.inputValue(entries),'docs.example.org');
  assert.equal(await page.inputValue(manual),'192.168.10.0/24');
  assert.ok(await page.isChecked(enabled));
  assert.ok(!await page.isChecked(accept));
  assert.deepEqual(prefs.AdvertiseRoutes,['0.0.0.0/0','::/0','192.168.10.0/24','1.1.1.1/32']);
  await page.click('#public-owned summary');
  assert.match(await page.innerText('#public-owned'),/1\.1\.1\.1\/32/);
  await page.uncheck(enabled);
  await page.click(submit);
  await review(page);
  assert.deepEqual(state.plans.at(-1),{action:'public_routes',params:{enabled:false,entries:['docs.example.org'],revision:'2'.repeat(64)}});
  await apply(page);
  assert.deepEqual(prefs.AdvertiseRoutes,['0.0.0.0/0','::/0','192.168.10.0/24']);
 });
}

test('accept routes changes only RouteAll, without touching SNAT or filters',async t=>{
 const {page,state}=await fixture(t);
 await page.check(accept);
 await page.click('#accept-routes-form [type=submit]');
 await review(page);
 assert.deepEqual(state.plans,[{action:'settings',params:{accept_routes:true}}]);
 await page.keyboard.press('Escape');
 await page.selectOption('#egress-form select','policy:wan');
 await page.click('#egress-form [type=submit]');
 await review(page);
 assert.deepEqual(state.plans.at(-1),{action:'egress',params:{target:'policy:wan'}});
 assert.equal(state.applies.length,0);
});
test('LAN dependency explains a blocked stop and links to access settings',async t=>{
 const {page,state}=await fixture(t,{overrides:{lan_required:true,accept:true}});
 assert.ok(await page.isChecked(accept));
 assert.ok(await page.isDisabled(accept));
 assert.equal(await page.getAttribute('#accept-lan a','href'),'#lan-access');
 assert.ok(await page.isVisible('#accept-lan'));
 assert.equal(state.plans.length,0);
});
test('manual IPv4 and IPv6 hosts get prefixes and managed route ownership is preserved',async t=>{
 const {page,state}=await fixture(t,{overrides:{enabled:true,entries:['dns.example.org'],owned:['1.1.1.1/32']}});
 assert.equal(await page.inputValue(manual),'192.168.10.0/24');
 await page.fill(manual,'192.168.10.0/24\n192.168.11.17\nfd02::8\nfd03::/64');
 await page.click('#routes-form [type=submit]');
 await review(page);
 assert.deepEqual(state.plans,[{action:'settings',params:{routes:['192.168.10.0/24','192.168.11.17/32','fd02::8/128','fd03::/64','1.1.1.1/32']}}]);
});
test('old panel and unavailable public API keep basic routes editable',async t=>{
 for(const options of [{version:'1.14.2'},{status:404},{status:503},{overrides:{entries:null}}]){
  const {page,state}=await fixture(t,options);
  assert.equal(await page.locator(form).count(),0);
  assert.ok(await page.isEnabled(manual));
  if(options.version)assert.equal(state.reads+state.egress,0);
  else assert.ok(await page.innerText('#public-error'));
  await page.check(accept);
  await page.click('#accept-routes-form [type=submit]');
  await review(page);
  assert.deepEqual(state.plans[0],{action:'settings',params:{accept_routes:true}});
 }
});
test('malformed public entries do not generate plans, canonical addresses deduplicate',async t=>{
 const {page,state}=await fixture(t);
 for(const value of ['','*.example.org','https://example.org','пример.рф','1.1.1.1/24','1.1.1.0/16','fd00::1','1.1.1.300',Array(33).fill('example.org').join('\n')]){
  await prepare(page,value);
  assert.ok(await page.innerText('#public-error'));
 }
 assert.equal(state.plans.length,0);
 await prepare(page,'1.1.1.1,1.1.1.1/32\n8.8.8.0/24\nSite.Example.Org.');
 await review(page);
 assert.deepEqual(state.plans[0].params.entries,['1.1.1.1/32','8.8.8.0/24','site.example.org']);
});
test('manual editor never restores drifted routes or silently drops unsaved edits',async t=>{
 const {page,state,view}=await fixture(t,{overrides:{pending:true,drift:true,degraded:true,enabled:true,entries:['srv.example.org'],owned:['1.1.1.1/32']}});
 assert.ok(await page.isDisabled('#routes-form [type=submit]'));
 assert.ok(await page.isVisible('#manual-protected'));
 assert.match(await page.innerText('#public-content'),/DNS/);
 await page.fill(manual,'10.0.0.1');
 view.pending=view.drift=false;
 await Promise.all([page.waitForResponse('**/api/public-routes'),page.click('#public-refresh')]);
 assert.equal(await page.inputValue(manual),'10.0.0.1');
 assert.equal(state.applies.length,0);
});
test('a late plan, a mismatched preview and stale revision cannot be applied',async t=>{
 const {page,state}=await fixture(t);
 let release;
 state.blockPlan=new Promise(resolve=>{release=resolve});
 await prepare(page);
 await page.fill(entries,'second.example.org');
 let cancelled=page.waitForResponse('**/api/actions/cancel');
 release();
 await cancelled;
 state.mismatch=true;
 cancelled=page.waitForResponse('**/api/actions/cancel');
 await page.click(submit);
 await cancelled;
 state.mismatch=false;
 state.stale=true;
 await page.click(submit);
 await page.waitForFunction(()=>document.querySelector('#public-error').textContent.includes('Refresh'));
 assert.equal(await page.locator('#confirm[open]').count(),0);
 assert.equal(state.applies.length,0);
 assert.equal(await page.inputValue(entries),'second.example.org');
});
test('loss of the apply response rereads published routes without a second write',async t=>{
 const {page,state}=await fixture(t);
 state.lost=true;
 await prepare(page);
 await review(page);
 await apply(page);
 assert.equal(state.applies.length,1);
 assert.equal(state.polls,0);
 assert.equal(await page.inputValue(entries),'docs.example.org');
});
test('a profile switch clears a pending preview and ignores late replies',async t=>{
 const {page,state}=await fixture(t);
 await prepare(page);
 await review(page);
 state.network='other';
 await page.evaluate(()=>refresh());
 assert.equal(await page.locator('#confirm[open]').count(),0);
 assert.equal(state.applies.length,0);
});
