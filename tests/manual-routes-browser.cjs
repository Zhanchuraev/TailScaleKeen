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

const catalog={version:'1.25.0',publish:true,catalog:true};
const dlg='.pub-dialog[open]',save=dlg+' [type=submit]';
for(const [width,lang] of [[320,'ru'],[390,'en'],[1280,'ru'],[1440,'en']]){
 test('catalogue tabs, drafts and router-style network editor '+width,async t=>{
  const {page,state}=await fixture(t,{...catalog,width,lang});
  await page.click('[data-add=dns]');
  await page.fill(dlg+' [name=labelText]','<video>');
  await page.fill(dlg+' textarea','8.8.8.1/24');
  await page.click(save);
  assert.ok(await page.innerText(dlg+' .error'));
  await page.fill(dlg+' textarea','8.8.8.0/24\n64.15.112.0/20\n2001:4860:4805::/48\nMusic.Example.org.\nwww.example.org');
  await fits(page);
  await page.click(save);
  assert.equal(await page.locator('#panel-dns video').count(),0);
  assert.equal(await page.locator('[data-enable]').count(),0);
  await page.click('[data-add=rule]');
  await page.click('#pub-policy [role=combobox]');
  await page.keyboard.press('End');
  await page.keyboard.press('Enter');
  assert.equal(await page.innerText('#pub-policy [role=combobox]'),'Home WAN');
  await page.click(save);
  assert.equal(state.plans.length,0);
  for(const theme of ['light','dark']){
   await page.evaluate(theme=>applyTheme(theme),theme);
   await fits(page);
  }
  if(lang==='en') assert.doesNotMatch(await page.innerText('#main'),/[а-яё]/i);
  if(process.env.TSK_SCREENSHOTS)await page.screenshot({path:require('node:path').join(process.env.TSK_SCREENSHOTS,'catalog-'+width+'.png'),fullPage:true});
  await page.click(submit);
  await review(page);
  const p=state.plans[0].params;
  assert.deepEqual(p.entries,['8.8.8.0/24','64.15.112.0/20','music.example.org','www.example.org']);
  assert.equal(p.catalog[0].name,'<video>');
  assert.equal(p.catalog[0].policy,'policy:wan');
  assert.equal(p.catalog[0].entries[2],'2001:4860:4805::/48');
  await page.keyboard.press('Escape');
  await page.click('#pub-receive');
  await page.click('#pub-assign');
  await page.locator('#pub-clients input').first().check();
  await page.selectOption(dlg+' [name=scope]','except');
  await page.selectOption(dlg+' [name=source]','peers');
  await page.click(save);
  assert.ok(await page.innerText(dlg+' .error'));
  await page.check('[name=peer][value=home]');
  await page.check('[name=peer][value=office]');
  await fits(page);
  await page.click(save);
  await page.click('#receiver-form [type=submit]');
  await review(page);
  const last=state.plans.at(-1),[a,b]=last.params.devices;
  assert.deepEqual(last.params.public_sources,{[b]:['home','office']});
  assert.deepEqual(last.params.grants[a],['192.168.7.0/24']);
  assert.deepEqual(last.params.grants[b],['192.168.7.0/24']);
  await page.keyboard.press('Escape');
  await page.click('#pub-assign');
  await page.selectOption(dlg+' [name=scope]','all');
  await page.selectOption(dlg+' [name=source]','off');
  await page.click(save);
  await page.click('#receiver-form [type=submit]');
  await review(page);
  assert.deepEqual(state.plans.at(-1).params.public_sources,{[a]:[],[b]:[]});
  await page.keyboard.press('Escape');
  await page.click('#pub-dns');
  assert.equal(await page.innerText('#panel-dns [data-edit]'),'<video>');
  assert.equal(state.applies.length,0);
 });
}
test('inactive TXT import retains all names and does not create rules',async t=>{
 const {page,state}=await fixture(t,catalog);
 await page.click('#pub-dns');
 await page.click('#panel-dns [data-import]');
 const text=Array.from({length:187},(_,i)=>'video'+i+'.example.org').join('\n');
 await page.setInputFiles(dlg+' input[type=file]',{name:'Video.txt',mimeType:'text/plain',buffer:Buffer.from(text)});
 await page.click(save);
 assert.equal(await page.innerText('[data-edit]'),'Video');
 assert.equal(await page.locator('#panel-dns [data-enable]').count(),0);
 await page.click(submit);
 await review(page);
 assert.equal(state.plans[0].params.catalog[0].entries.length,187);
 assert.equal(state.plans[0].params.enabled,false);
 assert.deepEqual(state.plans[0].params.entries,[]);
 await page.keyboard.press('Escape');
 await page.click('[data-remove]');
 await page.click(save);
 assert.equal(await page.locator('[data-edit]').count(),0);
});
test('existing entries stay in place, preview rejects changed metadata and refresh preserves the DNS list', async t=>{
 const {page,state}=await fixture(t,{...catalog,overrides:{enabled:true,entries:['old.example.org','8.8.8.8/32'],owned:['8.8.8.8/32']}});
 assert.equal(state.plans.length,0);
 assert.equal(await page.innerText('#pub-live td:first-child'),'8.8.8.8/32');
 await page.click('#pub-dns');
 await page.click('#panel-dns [data-enable]');
 state.badCatalog=true;
 await page.click(submit);
 await page.waitForFunction(()=>document.querySelector('#public-error').textContent.length);
 assert.equal(state.cancels.length,1);
 state.badCatalog=false;
 await page.click(submit);
 await review(page);
 await apply(page);
 await page.keyboard.press('Escape');
 await page.click('#pub-dns');
 assert.equal(await page.isChecked('#panel-dns [data-enable]'),false);
 assert.equal(state.applies.length,1);
});

test('an IP list, rule removal, and a stale plan do not change router settings',async t=>{
 const {page,state}=await fixture(t,{...catalog,overrides:{live:['192.168.10.0/24']}});
 await page.click('#panel-dns [data-import]');
 await page.fill(dlg+' [name=labelText]','Addresses');
 await page.fill(dlg+' textarea',Array.from({length:63},(_,i)=>'8.8.8.'+(i+1)).join('\n'));
 await page.click(save);
 assert.equal(await page.locator('[data-enable]:checked').count(),0);
 await page.click('[data-add=rule]');
 await page.click(save);
 assert.equal(await page.locator('[data-enable]:checked').count(),1);
 state.stale=true;
 await page.click(submit);
 await page.waitForFunction(()=>document.querySelector('#public-error').textContent.length);
 assert.equal(state.plans[0].params.entries.length,63);
 assert.equal(state.applies.length,0);
 await page.click('[data-unlink]');
 await page.click(save);
 assert.equal(await page.locator('[data-enable]').count(),0);
 assert.equal(await page.innerText('[data-edit]'),'Addresses');
 await page.click('#pub-reset');
 assert.equal(await page.locator('[data-edit]').count(),0);
});

test('named lists isolate devices, allow sharing and preserve LAN',async t=>{
 const {page,state}=await fixture(t,{...catalog,width:390});
 await page.click('#share-lists');
 await page.locator('[name=reader]').first().check();
 await page.click(save);
 await page.waitForSelector('#share-status:has-text("1")');
 assert.deepEqual(state.readers,['home']);
 await page.click('#pub-receive');
 await page.click('#pub-assign');
 await page.locator('#pub-clients input').first().check();
 await page.selectOption(dlg+' [name=source]','peers');
 for(const [i,id] of ['home','office'].entries()){
  await page.check('[name=peer][value='+id+']');
  const box=page.locator('[data-named="'+i+'"]');
  await box.locator('[name=allRoutes]').uncheck();
  await box.locator('[data-choices] input').first().check();
  assert.ok((await box.innerText()).includes('Video <'+id+'>'));
  assert.equal(await box.locator(id).count(),0);
 }
 await page.check('[name=listDNS]');
 await fits(page);
 await page.click(save);
 await page.click('#receiver-form [type=submit]');
 await review(page);
 const params=state.plans.at(-1).params,[a,b]=params.devices;
 assert.deepEqual(params.public_dns,[a]);
 assert.deepEqual(params.public_lists,{[a]:{home:['a'.repeat(32)],office:['b'.repeat(32)]}});
 assert.deepEqual(params.grants[b],['192.168.7.0/24']);
});
