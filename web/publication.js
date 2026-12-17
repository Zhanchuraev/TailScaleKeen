'use strict';

// Publication is a draft until the normal server-side plan is confirmed.
// No calls to the native router configuration API are made on this page.
const publicationPanel=(()=>{
 const tabs=[['ip','IPv4-маршруты'],['dns','Маршруты DNS'],['receive','Приём маршрутов']];
 const tr=uiText;
 const limit=1024, activeLimit=64;
 const invalid='Проверьте названия списков, адреса и повторы. В каталоге допускается до 1024 записей.';
 const tooMany='Включите не более 64 разных адресов и доменов одновременно.';
 const incomplete='Роутер вернул неполный ответ. Проверьте соединение.';
 const headers=keys=>'<thead><tr>'+keys.map(k=>'<th scope="col">'+tr(k)+'</th>').join('')+'</tr></thead>';
 const table=(labels,rows,empty)=>rows?`<table class="pub-table">${headers(labels)}<tbody>${rows}</tbody></table>`:
  `<p class="pub-empty muted">${tr(empty)}</p>`;
 function view(){
  return intro(tr('Публикация маршрутов'),tr('Направляйте трафик к выбранным адресам через нужный роутер или телефон без Exit Node.'))+
   `<div id="route-directions" class="publication">
   <div class="pub-tabs" role="tablist" aria-label="${tr('Публикация маршрутов')}">
   ${tabs.map(([id,text],i)=>`<button type="button" role="tab" id="pub-${id}" aria-selected="${!i}" aria-controls="panel-${id}" tabindex="${i?-1:0}">${tr(text)}</button>`).join('')}
   </div>
   <div id="public-routes">
    <div id="public-status" role="status"></div>
    <div id="public-error" class="error" role="alert"></div>
    <div id="public-content"></div>
    <div class="section-heading pub-live-heading"><h2>${tr('Действующие маршруты IPv4')}</h2>
    <button type="button" class="icon-button" id="public-refresh" title="${tr('Обновить')}" aria-label="${tr('Обновить')}">${icon('refresh')}</button></div>
    <div id="pub-live"></div>
    <details class="pub-policy"><summary>${tr('Выход для внешних адресов')}</summary>
     <section id="egress-section"><p class="muted">${tr("Получение политик подключений…")}</p></section>
    </details>
   </div>
   <div role="tabpanel" aria-labelledby="pub-receive" id="panel-receive" hidden>
    <section id="route-receive"><h2>${tr('Через другие устройства')}</h2>
     <div id="receiver-editor"></div>
     <a href="#lan-access">${tr('Настроить доступ устройств')}</a>
    </section>
   </div>
   </div><p class="muted small">${tr('Локальные сети публикуются отдельно.')} <a href="#routes">${tr('Подсети и DNS')}</a></p>`;
 }
 function select(id){
  const root=$('.publication');
  if(!root)return;
  for(const [key] of tabs){
   const tab=$('#pub-'+key,root),panel=$('#panel-'+key,root);
   tab.setAttribute('aria-selected',String(key===id));
   tab.tabIndex=key===id?0:-1;
   if(panel)panel.hidden=key!==id;
  }
  $('#public-routes',root).hidden=id==='receive';
 }
 function bind(){
  const controls=$$('.pub-tabs button');
  controls.forEach((b,i)=>{
   b.onclick=()=>select(tabs[i][0]);
   b.onkeydown=e=>{
    const j={ArrowLeft:(i+2)%3,ArrowRight:(i+1)%3,Home:0,End:2}[e.key];
    if(typeof j!=='number')return;
    e.preventDefault();controls[j].click();controls[j].focus();
   };
  });
 }
 function focus(selector){
  if(!$('.publication'))return;
  if(selector==='#route-receive')select('receive');
  if(selector==='#public-routes'||selector==='#egress-section')select('ip');
  if(selector==='#pub-dns')select('dns');
  if(selector==='#egress-section')$('.pub-policy').open=true;
 }
 function modal(title,content,submit,accept='Сохранить'){
  const dialog=document.createElement('dialog');
  dialog.className='pub-dialog';
  dialog.setAttribute('aria-labelledby','publication-title');
  dialog.innerHTML=`<form>
   <div class="dialog-head"><h2 id="publication-title">${tr(title)}</h2>
    <button type="button" class="icon-button" data-cancel aria-label="${tr('Закрыть')}">×</button></div>
   ${content}
   <p role="alert" class="dialog-error error"></p>
   <div class="dialog-actions"><button type="submit" class="primary">${tr(accept)}</button>
   <button type="button" data-cancel>${tr('Отмена')}</button></div>
   </form>`;
  $('.publication').append(dialog);
  const form=$('form',dialog);
  decorateFields(form);
  $$('[data-cancel]',form).forEach(b=>b.onclick=()=>dialog.close());
  form.onsubmit=e=>{
   e.preventDefault();
   const problem=submit(form);
   if(problem){$('.error',form).textContent=tr(problem);return}
   dialog.close();
  };
  dialog.onclose=()=>dialog.remove();
  dialog.showModal();
  return form;
 }
 function matches(actual,expected){
  return Array.isArray(actual)&&actual.length===expected.length&&actual.every((r,i)=>{
   const a=expected[i];
   return r&&Object.keys(r).length===4&&r.name===a.name&&r.kind===a.kind&&r.enabled===a.enabled&&
    JSON.stringify(r.entries)===JSON.stringify(a.entries);
  });
 }
 const active=list=>[...new Set(list.filter(r=>r.enabled).flatMap(r=>r.entries))];
 const size=list=>list.reduce((n,r)=>n+r.entries.length,0);
 function validate(list,parse){
  if(!Array.isArray(list)||list.length>limit)return invalid;
  const keys=new Set();
  for(const r of list){
   if(!r||Object.keys(r).length!==4||typeof r.enabled!=='boolean'||typeof r.name!=='string'||
    r.name!==r.name.trim()||[...r.name].length>64||/[\p{Cc}\p{Cf}]/u.test(r.name)||
    !Array.isArray(r.entries)||!r.entries.length||!r.entries.every(s=>typeof s==='string'))return invalid;
   if(r.kind==='ipv4'){
    if(r.entries.length!==1||!r.entries[0].includes('/'))return invalid;
   }else if(r.kind!=='dns'||!r.name||r.entries.some(s=>s.includes('/')))return invalid;
   if(JSON.stringify(parse(r.entries.join('\n'),limit))!==JSON.stringify(r.entries))return invalid;
   const key=r.kind+':'+(r.kind==='dns'?r.name.toLowerCase():r.entries[0]);
   if(keys.has(key))return invalid;
   keys.add(key);
  }
  if(size(list)>limit)return invalid;
  if(active(list).length>activeLimit)return tooMany;
  return '';
 }
 function migrate(state){
  if(state.catalog!==null)return state.catalog;
  const rows=state.entries.filter(v=>v.includes('/')).map(v=>({kind:'ipv4',name:'',enabled:state.enabled,entries:[v]}));
  const names=state.entries.filter(v=>!v.includes('/'));
  if(names.length)rows.push({kind:'dns',name:tr('Сохранённые домены'),enabled:state.enabled,entries:names});
  return rows;
 }
 function mask(bits){return '255.255.255.'+(256-2**(32-bits))}
 function download(filename,text){
  const a=document.createElement('a');
  a.download=filename;
  a.href=URL.createObjectURL(new Blob([text+'\n'],{type:'text/plain;charset=utf-8'}));
  a.click();setTimeout(()=>URL.revokeObjectURL(a.href),3000);
 }
 function draw(root,state,warnings,parse){
  let list=migrate(state);
  if(validate(list,parse)||state.catalog!==null&&(JSON.stringify(active(list))!==JSON.stringify(state.entries)||state.enabled!==!!state.entries.length)||
    !Array.isArray(state.live)||!state.live.every(x=>typeof x==='string'))throw Error(tr(incomplete));
  root.innerHTML=`<form id="public-routes-form">
   <section role="tabpanel" id="panel-ip" aria-labelledby="pub-ip"></section>
   <section role="tabpanel" id="panel-dns" aria-labelledby="pub-dns" hidden></section>
   <p class="pub-count muted small" role="status"></p>
   <p class="muted small">${tr('Лимит объявлений с учётом локальных сетей и DNS')} · 64. ${tr('Для внешних маршрутов доступно')} · ${Math.max(0,64-state.live.filter(v=>!state.owned.includes(v)).length)}.</p>
   ${warnings.length?`<div class="note warn">${warnings.join(' ')}</div>`:''}
   <div class="form-actions"><button type="submit" class="primary">${tr('Проверить и применить')}</button>
   <button type="button" class="text-link" id="pub-reset">${tr('Отменить изменения')}</button></div>
  </form>`;
  const form=$('#public-routes-form',root),error=$('#public-error');
  const snapshot=()=>JSON.stringify(list);
  let initial=snapshot();
  const changed=()=>form.isConnected&&initial!==snapshot();
  const editor={snapshot,changed,saved(value){initial=value;if(form.isConnected)paint()}};
  settingsEditors.set(form.id,editor);
  form.refreshPolicy=async()=>{
   try{
    const next=await api('/api/public-routes');
    if(form.isConnected&&state.input_revision&&state.input_revision===next.input_revision&&/^[a-f0-9]{64}$/.test(next.revision)){
     state.revision=next.revision;return;
    }
   }catch{}
   if(form.isConnected)error.textContent=tr('Настройки или профиль изменились. Обновите список маршрутов.');
  };
  const effective=state.owned.filter(v=>state.live.includes(v));
  $('#pub-live').innerHTML=table(['Сеть назначения','Интерфейс'],effective.map(v=>
   `<tr><td>${E(v)}</td><td>Tailscale</td></tr>`).join(''),'Нет действующих маршрутов')+
   `<p class="muted small">${tr('Показаны объявления этой панели. Одобрение и доступ проверяйте в Headscale или Tailscale.')}</p>`;
  const replace=(next)=>{
   const problem=validate(next,parse);
   if(problem)return problem;
   list=next;error.textContent='';paint();return '';
  };
  function edit(i,kind){
   const row=list[i],dns=kind==='dns',v=row?.entries[0]||'', [ip,bits]=dns?['','32']:v.split('/');
   const fields=dns?
    `<label>${tr('Название списка')}<input name="labelText" maxlength="64" required value="${E(row?.name)}" autofocus></label>
    <label>${tr('Доменные имена')}<textarea name="domains" rows="8" autocapitalize="off" spellcheck="false" required placeholder="example.org&#10;video.example.org">${E(row?.entries.join('\n'))}</textarea></label>
    <p class="muted small">${tr('Точные имена, по одному в строке. Поддомены укажите отдельно. Для кириллицы используйте Punycode.')}</p>`:
    `<label>${tr('Тип маршрута')}<select name="type">
     <option value="host">${tr('Маршрут до узла')}</option>
     <option value="network" ${bits&&bits!=='32'?'selected':''}>${tr('Маршрут до сети')}</option>
    </select></label>
    <label>${tr('Описание')}<input name="labelText" maxlength="64" value="${E(row?.name)}"></label>
    <label><span id="pub-destination"></span><input name="ip" required autofocus inputmode="decimal" value="${E(ip)}" placeholder="8.8.8.8"></label>
    <label>${tr('Маска подсети')}<select name="bits">${Array.from({length:8},(_,n)=>`<option value="${24+n}" ${Number(bits)===24+n?'selected':''}>${mask(24+n)} (/${24+n})</option>`).join('')}</select></label>`;
   const f=modal(dns?'Список доменных имён':'Параметры маршрута',check('enable',tr('Включено'),'',row?.enabled??true)+fields,form=>{
    const e=form.elements,on=e.enable.checked;
    const value=dns?e.domains.value:e.ip.value.trim()+'/'+(e.type.value==='host'?'32':e.bits.value);
    const entries=parse(value,limit);
    if(!entries?.length||entries.some(x=>x.includes('/')===dns)||!dns&&entries.length!==1)
     return dns?'Укажите точные доменные имена без ссылок и масок.':'Проверьте IPv4 и начало сети для выбранной маски.';
    const next=list.slice();
    next[i<0?list.length:i]={kind,name:e.labelText.value.trim(),enabled:on,entries};
    return replace(next);
   });
   if(!dns){
    const type=f.elements.type;
    const update=()=>{
     const host=type.value==='host';
     $('#pub-destination',f).textContent=tr(host?'Адрес узла назначения':'Адрес сети назначения');
     f.elements.bits.closest('label').hidden=host;
     f.elements.bits.disabled=host;
    };
    type.onchange=update;update();
   }
  }
  function upload(kind){
   const dns=kind==='dns';
   const f=modal('Загрузить из файла',`<input type="file" accept=".txt,text/plain" aria-label="${tr('Загрузить')}" name="file">
    ${dns?`<label>${tr('Название списка')}<input name="labelText" maxlength="64" required></label>`:''}
    <label>${tr(dns?'Доменные имена':'Адреса IPv4 и сети')}<textarea name="valuesText" rows="8" placeholder="${dns?'example.org':'1.1.1.1&#10;8.8.8.0/24'}" required spellcheck="false"></textarea></label>
    <p class="muted small">${tr('Вставьте список или откройте TXT. По одной записи в строке. Новые записи будут выключены.')}</p>`,form=>{
    const entries=parse(form.elements.valuesText.value,limit);
    if(!entries?.length||entries.some(v=>v.includes('/')===dns))return invalid;
    const rows=dns?[{kind,name:form.elements.labelText.value.trim(),enabled:false,entries}]:
     entries.map(v=>({kind,name:'',enabled:false,entries:[v]}));
    return replace(list.concat(rows));
   },'Добавить');
   const file=f.elements.file,text=f.elements.valuesText;
   file.onchange=async()=>{
    if(!file.files[0])return;
    const btn=$('[type=submit]',f);
    file.disabled=btn.disabled=true;text.readOnly=true;text.value='';
    try{
     if(file.files[0].size>300*1024)throw Error();
     text.value=new TextDecoder('utf-8',{fatal:true}).decode(await file.files[0].arrayBuffer());
     if(dns&&!f.elements.labelText.value)f.elements.labelText.value=file.files[0].name.replace(/\.txt$/i,'').slice(0,64);
     $('.error',f).textContent='';
    }catch{$('.error',f).textContent=tr('Нужен текстовый файл UTF-8 до 300 КБ.')}
    finally{file.disabled=btn.disabled=false;text.readOnly=false}
   };
  }
  function paint(){
   const count=active(list).length;
   $('.pub-count',form).textContent=tr('Записей')+' '+size(list)+' / '+limit+' · '+tr('Включено')+' '+count+' / '+activeLimit+(changed()?' · '+tr('Изменения не сохранены'):'');
   $('#pub-reset').hidden=!changed();
   $('[type=submit]',form).disabled=!changed()&&!state.drift&&!state.degraded&&!state.pending;
   for(const kind of ['ipv4','dns']){
    const dns=kind==='dns',section=$(dns?'#panel-dns':'#panel-ip');
    const records=list.map((r,i)=>({r,i})).filter(({r})=>r.kind===kind);
    const allOn=records.length&&records.every(({r})=>r.enabled);
    const rows=records.map(({r,i})=>{
     const title=dns?r.name:r.entries[0];
     const final=state.dns_addresses||{};
     const ips=dns&&r.enabled&&r.entries.every(v=>Object.hasOwn(final,v)&&Array.isArray(final[v]))?
      new Set(r.entries.flatMap(v=>final[v])).size:'—';
     const edit=`<button type="button" class="text-link" data-edit="${i}">${E(title)}</button>`;
     return `<tr><td><label class="check-row"><input type="checkbox" aria-label="${tr('Включено')} · ${E(title)}" data-enable="${i}" ${r.enabled?'checked':''}></label></td>
     <td>${edit}</td>
     ${dns?`<td data-label="${tr('Доменные имена')}">${r.entries.length}</td><td data-label="IPv4">${ips}</td>`:`<td>${E(r.name||'—')}</td><td>${tr(title.endsWith('/32')?'Узел':'Сеть')}</td>`}
     <td><div class="pub-tools">
     ${dns?`<button type="button" class="text-link" data-export="${i}" aria-label="${tr('Сохранить в файл')} · ${E(title)}">${tr('Скачать')}</button>`:''}
     <button type="button" class="text-link" data-remove="${i}" aria-label="${tr('Удалить')} · ${E(title)}">${tr('Удалить')}</button></div></td></tr>`;
    }).join('');
    section.innerHTML=`<h2>${tr(dns?'Списки доменных имён':'Пользовательские маршруты')}</h2>
     <div class="pub-tools">
      <button type="button" class="primary" data-add="${kind}">${tr('Добавить')}</button>
      <button type="button" data-import>${tr('Загрузить')}</button>
      ${dns?'':`<button type="button" data-save ${rows?'':'disabled'}>${tr('Сохранить в файл')}</button>`}
      ${rows?`<button type="button" class="text-link" data-toggle-all>${tr(allOn?'Выключить все':'Включить все')}</button>`:''}
     </div>
     ${table(dns?['Включено','Название списка','Доменные имена','IPv4-адреса','Управление']:
     ['Включено','Сеть назначения','Описание','Тип','Управление'],rows,dns?'Нет списков доменных имён':'Нет пользовательских маршрутов')}
     <p class="muted small">${tr(dns?'Только точные имена. Число IPv4 видно после проверки DNS. Сайты с общим IP тоже могут сменить маршрут.':
     'Внешний IPv4 или сеть /24–/32. Локальные сети и Exit Node настраиваются отдельно.')}</p>`;
    $('[data-add]',section).onclick=()=>edit(-1,kind);
    $('[data-import]',section).onclick=()=>upload(kind);
    if(rows)$('[data-toggle-all]',section).onclick=()=>{
     const problem=replace(list.map(r=>r.kind===kind?{...r,enabled:!allOn}:r));
     if(problem){error.textContent=tr(problem);toast(tr(problem),true)}
    };
    if(!dns)$('[data-save]',section).onclick=()=>download('routes.txt',records.map(({r})=>r.entries[0]).join('\n'));
   }
   $$('[data-edit]',form).forEach(b=>b.onclick=()=>edit(Number(b.dataset.edit),list[b.dataset.edit].kind));
   $$('[data-export]',form).forEach(b=>b.onclick=()=>download('domains-'+(Number(b.dataset.export)+1)+'.txt',list[b.dataset.export].entries.join('\n')));
   $$('[data-remove]',form).forEach(b=>b.onclick=()=>{
    const i=Number(b.dataset.remove),row=list[i];
    modal('Удалить запись?',`<p>${E(row.kind==='dns'?row.name:row.entries[0])}</p>`,()=>replace(list.filter((_,idx)=>idx!==i)),'Удалить');
   });
   $$('[data-enable]',form).forEach(box=>box.onchange=()=>{
    const i=Number(box.dataset.enable),next=list.slice();
    next[i]={...next[i],enabled:box.checked};
    const problem=replace(next);
    if(problem){box.checked=!box.checked;error.textContent=tr(problem);toast(tr(problem),true)}
    else $('[data-enable="'+i+'"]',form).focus({preventScroll:true});
   });
  }
  $('#pub-reset').onclick=()=>replace(JSON.parse(initial));
  form.onsubmit=e=>{
   e.preventDefault();
   const problem=validate(list,parse);
   if(problem){error.textContent=tr(problem);return}
   if(settingsEditors.get('egress-form')?.changed()){
    error.textContent=tr("Сначала примените или отмените выбор политики доступа.");$('.pub-policy').open=true;return;
   }
   const entries=active(list);
   plan('public_routes',{enabled:!!entries.length,entries,catalog:list,revision:state.revision},undefined,editor);
  };
  paint();
  select($('.pub-tabs [aria-selected=true]').id.slice(4));
 }
 // A bulk edit changes public_sources only. Do not enrol new LAN clients
 // or replace the existing grants, segment filters, ports or schedules.
 function receive(root,state,revision,devices,peers,name){
  const draft=new Map(Object.entries(state.public_sources||{}));
  const snapshot=()=>JSON.stringify([...draft].sort(([a],[b])=>a.localeCompare(b)));
  let initial=snapshot();
  root.innerHTML=`<form id="receiver-form">
   <div class="pub-tools"><button type="button" class="primary" id="pub-assign">${tr('Выбрать устройства')}</button></div>
   <div id="pub-receivers"></div>
   <p class="muted small">${tr('Выбор применяется к устройствам из «Доступа устройств» на момент сохранения. Публикация и доступ к локальным сетям сохраняются.')}</p>
   <div class="form-actions"><button type="submit">${tr('Сохранить приём')}</button>
   <button type="button" class="text-link" id="receiver-reset">${tr('Отменить изменения')}</button></div></form>`;
  const form=$('#receiver-form');
  const changed=()=>form.isConnected&&initial!==snapshot();
  const editor={snapshot,changed,saved(value){initial=value;if(form.isConnected)paint()}};
  settingsEditors.set(form.id,editor);
  function paint(){
   const rows=devices.map((row,i)=>{
    const [ip,mac]=row.split(' '),ids=draft.get(row);
    const sources=ids===undefined?tr('Как в режиме доступа'):ids.length?ids.map(name).join(', '):tr('Не принимать');
    return `<tr><td><button type="button" data-client="${i}" class="text-link">${E(ip)}</button><small>${E(mac)}</small></td>
     <td>${E(sources)}</td><td><button type="button" class="text-link" data-client="${i}" aria-label="${tr('Изменить')} · ${E(ip)}">${tr('Изменить')}</button></td></tr>`;
   }).join('');
   $('#pub-receivers',form).innerHTML=table(['Устройство в локальной сети','Источники маршрутов','Управление'],rows,'');
   $$('[data-client]',form).forEach(b=>b.onclick=()=>assign(devices[b.dataset.client]));
   $('[type=submit]',form).disabled=!changed();
   $('#receiver-reset').hidden=!changed();
  }
  function assign(single){
   const ids=draft.get(single)||[];
   const selected=single?(draft.has(single)?ids.length?'peers':'off':'follow'):'';
   const available=[...new Set([...peers.keys(),...ids])].sort((a,b)=>name(a).localeCompare(name(b)));
   const f=modal('Приём маршрутов',`
    <label>${tr('Устройства')}<select name="scope">
     <option value="selected">${tr('Выбранные устройства')}</option>
     <option value="all">${tr('Все из списка')}</option>
     <option value="except">${tr('Все из списка, кроме выбранных')}</option>
    </select></label>
    <div class="pub-options" id="pub-clients">${devices.map((row,i)=>
     `<label><input type="checkbox" name="client" value="${i}" ${single===row?'checked':''}><span>${E(row.split(' ')[0])}<small>${E(row.split(' ')[1])}</small></span></label>`).join('')}</div>
    <label>${tr('Принимать внешние маршруты')}<select name="source">
     <option value="" disabled>${tr('Выберите режим')}</option>
     <option value="peers">${tr('От выбранных источников')}</option>
     <option value="off">${tr('Не принимать')}</option>
     <option value="follow">${tr('Как в режиме доступа')}</option>
    </select></label>
    <div class="pub-options" id="pub-sources">${available.map(id=>`<label>
      <input type="checkbox" name="peer" value="${E(id)}" ${ids.includes(id)?'checked':''}>
      <span>${E(name(id))}<small>${E(address(peers.get(id)))}${peers.get(id)?.Online?'':' · '+tr('Не в сети')}</small></span></label>`).join('')||tr('Нет доступных устройств')}</div>
    <p class="muted small" role="status" id="pub-count"></p>`,form=>{
    const clients=targets(),mode=form.elements.source.value;
    if(!clients.length||!mode)return 'Выберите устройства и режим приёма.';
    const picked=$$('[name=peer]:checked',form).map(c=>c.value).sort();
    if(mode==='peers'&&(!picked.length||picked.length>64))return 'Выберите от 1 до 64 источников.';
    for(const row of clients){
     if(mode==='follow')draft.delete(row);
     else draft.set(row,mode==='off'?[]:picked);
    }
    paint();return '';
   });
   const mode=f.elements.source,scope=f.elements.scope;
   if(single)scope.onchange=()=>{mode.value=''};
   mode.value=selected;
   function targets(){
    const choices=new Set($$('[name=client]:checked',f).map(c=>devices[c.value]));
    return devices.filter(row=>scope.value==='all'||choices.has(row)===(scope.value==='selected'));
   }
   function update(){
    $('#pub-clients').hidden=scope.value==='all';
    $('#pub-sources').hidden=mode.value!=='peers';
    $('#pub-count').textContent=tr('Устройств в группе')+' · '+targets().length+' / '+devices.length;
   }
   f.onchange=update;update();
  }
  $('#pub-assign').onclick=()=>assign(null);
  $('#receiver-reset').onclick=()=>{
   draft.clear();
   for(const [row,ids] of JSON.parse(initial))draft.set(row,ids);
   paint();
  };
  form.onsubmit=e=>{
   e.preventDefault();
   const params={};
   for(const k of ['mode','bridges','devices','grants','device_modes','subnets','peer_grants','limits'])if(state[k]!=null)params[k]=state[k];
   params.public_sources=Object.fromEntries(draft);
   if(changed())plan('lan_access',params,revision,editor);
  };
  paint();
 }
 return {view,bind,draw,receive,matches,focus};
})();
