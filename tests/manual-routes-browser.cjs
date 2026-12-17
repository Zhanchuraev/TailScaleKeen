const {test,assert,form,enabled,entries,submit,manual,accept,revision,fixture,fits,prepare,review,apply}=require('./route-fixture.cjs');

for(const [width,lang] of [[320,'ru'],[390,'en'],[1280,'ru'],[1440,'en']]){
 test('publish and receive independently at '+width,async t=>{
  const {page,state}=await fixture(t,{width,lang,publish:true,version:'1.22.0'});
  await page.waitForSelector('#egress-form');
  assert.equal(state.plans.length,0);
  assert.equal(await page.locator('#main [name=advertise_exit],#main [name=accept_routes]').count(),0);
  await page.fill(entries,'docs.example.org\n8.8.8.0/24\n1.1.1.1');
  await page.check(enabled);
  await page.click('[data-edit-route="0"]');
  assert.equal(await page.locator(entries).evaluate(e=>e.value.slice(e.selectionStart,e.selectionEnd)),'docs.example.org');
  await page.click('[data-delete-route="2"]');
  for(const theme of ['light','dark']){
   await page.evaluate(theme=>applyTheme(theme),theme);
   await fits(page);
  }
  if(lang==='en') assert.doesNotMatch(await page.innerText('#main'),/[а-яё]/i);
  if(process.env.TSK_SCREENSHOTS)await page.screenshot({path:require('node:path').join(process.env.TSK_SCREENSHOTS,'manual-'+width+'.png'),fullPage:true});
  await page.click(submit);
  await review(page);
  assert.deepEqual(state.plans[0],{action:'public_routes',params:{enabled:true,entries:['docs.example.org','8.8.8.0/24'],revision}});
  await page.keyboard.press('Escape');
  await page.locator('#receiver-form [name=external]').check();
  await page.selectOption('#receiver-form [data-route-peer]','home');
  await page.selectOption('#receiver-form [data-route-peer]','office');
  await page.click('#receiver-form [type=submit]');
  await review(page);
  const last=state.plans.at(-1),row=last.params.devices[0];
  assert.equal(last.action,'lan_access');
  assert.deepEqual(last.params.public_sources[row],['home','office']);
  assert.deepEqual(last.params.grants[row],['192.168.7.0/24']);
  assert.equal(last.lan_revision,revision);
  await page.keyboard.press('Escape');
  await page.uncheck('#receiver-form [name=external]');
  await page.click('#receiver-form [type=submit]');
  await review(page);
  assert.deepEqual(state.plans.at(-1).params.public_sources[row],[]);
  assert.deepEqual(state.plans.at(-1).params.grants,last.params.grants);
  assert.equal(await page.inputValue(entries),'docs.example.org\n8.8.8.0/24');
  assert.equal(state.applies.length,0);
 });
}
test('egress changes need review before a separate public list is published',async t=>{
 const {page,state}=await fixture(t,{publish:true,version:'1.22.0'});
 await page.selectOption('#egress-form select','policy:wan');
 await prepare(page);
 assert.equal(state.plans.length,0);
 assert.ok(await page.innerText('#public-error'));
 await page.click('#egress-form [type=submit]');
 await review(page);
 assert.deepEqual(state.plans[0],{action:'egress',params:{target:'policy:wan'}});
 assert.equal(state.applies.length,0);
});

test('after saving the policy keep the list and review it against the current revision',async t=>{
 const {page,state}=await fixture(t,{publish:true,version:'1.22.0'});
 await page.fill(entries,'docs.example.org');
 await page.check(enabled);
 await page.selectOption('#egress-form select','policy:wan');
 await page.click('#egress-form [type=submit]');
 await review(page);
 await apply(page);
 await page.locator('#job[open] button').first().click({timeout:800}).catch(()=>{});
 await page.keyboard.press('Escape');
 assert.equal(await page.inputValue(entries),'docs.example.org');
 await page.click(submit);
 await review(page);
 assert.deepEqual(state.plans.at(-1),{action:'public_routes',params:{enabled:true,entries:['docs.example.org'],revision:'9'.repeat(64)}});
 assert.equal(state.applies.length,1);
});
