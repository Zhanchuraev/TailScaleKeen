'use strict';

// Publication is a draft until the normal server-side plan is confirmed.
// No calls to the native router configuration API are made on this page.
const publicationPanel=(()=>{
 const tabs=[['dns','Маршруты DNS'],['receive','Приём маршрутов']];
 const tr=uiText;
 const limit=2048, activeLimit=1024;
 const invalid='Проверьте названия списков, адреса и повторы. В каталоге допускается до 2048 записей.';
 const tooMany='В правилах можно включить до 1024 разных доменов и IPv4.';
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
    const j={ArrowLeft:1-i,ArrowRight:1-i,Home:0,End:1}[e.key];
    if(typeof j!=='number')return;
    e.preventDefault();controls[j].click();controls[j].focus();
   };
  });
 }
 function focus(selector){
  if(!$('.publication'))return;
  if(selector==='#route-receive')select('receive');
  if(selector==='#public-routes'||selector==='#egress-section')select('dns');
  if(selector==='#pub-dns')select('dns');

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
  form.onsubmit=async e=>{
   e.preventDefault();
   const btn=$('[type=submit]',form);
   if(btn.disabled)return;
   btn.disabled=true;
   let problem;
   try{problem=await submit(form)}
   catch(error){$('.dialog-error',form).textContent=error.message;return}
   finally{btn.disabled=false}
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
   return r&&Object.keys(r).length===Object.keys(a).length&&r.name===a.name&&r.kind===a.kind&&r.enabled===a.enabled&&
    r.policy===a.policy&&JSON.stringify(r.entries)===JSON.stringify(a.entries);
  });
 }
 const active=list=>[...new Set(list.filter(r=>r.enabled).flatMap(r=>r.entries.filter(s=>!s.includes(':'))))];
 const size=list=>list.reduce((n,r)=>n+r.entries.length,0);
 const v6only='IPv6 хранится в списке. Для публикации добавьте домен или публичный IPv4.';
 const policyOf=r=>r.kind==='list'?r.policy:'system';
 const titleOf=r=>r.kind==='ipv4'?r.entries[0]:r.name;
 function entry(text,parse){
  let s=text.trim().toLowerCase().replaceAll('\\.','.');
  if(!s)return null;
  if(s.includes(':')){
   if(!/^[a-f0-9:]+(?:\/\d{1,3})?$/.test(s))return null;
   const [ip,bits='128']=s.split('/'),n=Number(bits);
   if(n<24||n>128||!ip.includes(':'))return null;
   try{
    const host=new URL('http://['+ip+']/').hostname.slice(1,-1);
    const [left,right]=host.split('::').map(v=>v?v.split(':'):[]);
    const nums=right?[...left,...Array(8-left.length-right.length).fill('0'),...right]:left;
    if(!/^[23]/.test(host)||nums.some((x,i)=>parseInt(x,16)%2**Math.max(0,Math.min(16,(i+1)*16-n))))return null;
    return host+'/'+n;
   }catch{return null}
  }
  const ip=/^(\d+(?:\.\d+){3})(?:\/(\d{1,2}))?$/.exec(s);
  if(ip){
   const parts=ip[1].split('.').map(Number),bits=Number(ip[2]||32);
   if(bits<14||bits>32||parts.some(v=>v>255)||parts.join('.')!==ip[1]||parts.reduce((n,v)=>n*256+v,0)%2**(32-bits))return null;
   const [a,b]=parts;
   if(a===0||a===10||a===127||a>=224||a===100&&b>=64&&b<128||a===169&&b===254||
    a===172&&b>=16&&b<=31||a===192&&b===168||a===198&&(b===18||b===19))return null;
   return ip[1]+'/'+bits;
  }
  if(!/^[\p{L}\p{M}\p{N}.-]+$/u.test(s))return null;
  if(/[^\x00-\x7f]/.test(s))try{s=new URL('https://'+s).hostname}catch{return null}
  const parsed=parse(s,1);
  return parsed?.length===1&&!parsed[0].includes('/')?parsed[0]:null;
 }
 function parseMixed(text,parse){
  const values=new Set();
  for(const [i,raw] of text.split(/[\n,]/).entries()){
   if(!raw.trim())continue;
   const v=entry(raw,parse);
   if(!v)return {error:tr('Проверьте строку')+' '+(i+1)+' · '+raw.slice(0,60)};
   values.add(v);
  }
  return {values:[...values]};
 }
 function validate(list,parse){
  if(!Array.isArray(list)||list.length>limit)return invalid;
  const keys=new Set();
  for(const r of list){
   if(!r||Object.keys(r).length!==(r.kind==='list'?5:4)||typeof r.enabled!=='boolean'||typeof r.name!=='string'||
    r.name!==r.name.trim()||[...r.name].length>64||/[\p{Cc}\p{Cf}]/u.test(r.name)||
    !Array.isArray(r.entries)||!r.entries.length||!r.entries.every(s=>typeof s==='string'))return invalid;
   if(r.kind==='ipv4'){
    if(r.entries.length!==1||!r.entries[0].includes('/'))return invalid;
   }else if(r.kind==='list'){
    if(!r.name||typeof r.policy!=='string'||(!r.policy&&r.enabled)||r.policy&&!/^(system|policy:[a-zA-Z0-9_-]{1,32})$/.test(r.policy))return invalid;
    if(r.enabled&&r.entries.every(v=>v.includes(':')))return v6only;
   }else if(r.kind!=='dns'||!r.name||r.entries.some(s=>s.includes('/')))return invalid;
   const values=r.kind==='list'?parseMixed(r.entries.join('\n'),parse).values:parse(r.entries.join('\n'),limit);
   if(JSON.stringify(values)!==JSON.stringify(r.entries))return invalid;
   const key=r.kind==='ipv4'?'ip:'+r.entries[0]:'list:'+r.name.toLowerCase();
   if(keys.has(key))return tr('Список с таким именем уже есть.');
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
 function download(filename,text){
  const a=document.createElement('a');
  a.download=filename;
  a.href=URL.createObjectURL(new Blob([text+'\n'],{type:'text/plain;charset=utf-8'}));
  a.click();setTimeout(()=>URL.revokeObjectURL(a.href),3000);
 }
 // Keyboard focus stays on the combobox while the listbox is open.
 function combo(form,id,title,items,initial){
  const wrap=$('#'+id,form);
  wrap.className='pub-select';
  wrap.innerHTML=`<span id="${id}-label">${tr(title)}</span>
   <button type="button" role="combobox" aria-labelledby="${id}-label" aria-controls="${id}-options" aria-expanded="false" aria-haspopup="listbox"></button>
   <div id="${id}-options" role="listbox" aria-labelledby="${id}-label" hidden></div>`;
  const btn=$('button',wrap),box=$('[role=listbox]',wrap);
  let index=items.findIndex(v=>v.id===initial),cursor=-1;
  const options=items.map((item,k)=>{
   const el=document.createElement('div');
   el.setAttribute('role','option');el.id=id+'-opt-'+k;
   el.textContent=item.label;
   if(item.disabled)el.setAttribute('aria-disabled','true');
   el.onmousedown=e=>e.preventDefault();
   el.onclick=()=>choose(k);
   box.append(el);
   return el;
  });
  function close(){
   box.hidden=true;btn.setAttribute('aria-expanded','false');
   btn.removeAttribute('aria-activedescendant');
  }
  function show(){
   btn.textContent=items[index]?.label||tr('Выберите из списка');
   options.forEach((v,k)=>v.setAttribute('aria-selected',String(k===index)));
  }
  function choose(k){
   if(k<0||items[k].disabled)return;
   index=k;close();show();btn.focus();
  }
  function move(k){
   cursor=k;
   options.forEach((v,i)=>v.classList.toggle('current',i===k));
   if(k>=0){
    btn.setAttribute('aria-activedescendant',options[k].id);
    const el=options[k];
    if(el.offsetTop<box.scrollTop)box.scrollTop=el.offsetTop;
    if(el.offsetTop+el.offsetHeight>box.scrollTop+box.clientHeight)box.scrollTop=el.offsetTop+el.offsetHeight-box.clientHeight;
   }
  }
  function open(){
   const rect=btn.getBoundingClientRect(),below=innerHeight-rect.bottom-12,up=below<190&&rect.top>below;
   const height=Math.max(50,Math.min(270,up?rect.top-12:below));
   Object.assign(box.style,{left:rect.left+'px',width:rect.width+'px',maxHeight:height+'px',
    top:up?'auto':rect.bottom+'px',bottom:up?(innerHeight-rect.top)+'px':'auto'});
   box.hidden=false;btn.setAttribute('aria-expanded','true');
   move(index<0?items.findIndex(v=>!v.disabled):index);
  }
  btn.onclick=()=>box.hidden?open():close();
  btn.onblur=close;
  btn.onkeydown=e=>{
   if(e.key==='Escape'&&!box.hidden){e.preventDefault();e.stopPropagation();close();return}
   if(['Enter',' '].includes(e.key)&&!box.hidden){e.preventDefault();choose(cursor);return}
   if(!['ArrowDown','ArrowUp','Home','End'].includes(e.key))return;
   e.preventDefault();
   if(box.hidden){open();return}
   const step=['ArrowDown','Home'].includes(e.key)?1:-1;
   let k=e.key==='Home'?-1:e.key==='End'?items.length:cursor;
   do{k+=step}while(items[k]?.disabled);
   if(items[k])move(k);
  };
  const dialog=form.closest('dialog');
  dialog.addEventListener('scroll',close);
  window.addEventListener('resize',close);
  dialog.addEventListener('close',()=>window.removeEventListener('resize',close),{once:true});
  show();
  return ()=>items[index]?.disabled?undefined:items[index]?.id;
 }

 function shareAccess(root,state){
  if(!state.reader_revision)return;
  const btn=$('#share-lists',root),status=$('#share-status',root);
  function paint(){
   const count=state.readers.length;
   status.textContent=count?tr('Разрешено устройств')+' · '+count+(state.reader_ready?' · '+tr('Доступ открыт'):' · '+tr('Ожидание запуска или публикации')):tr('Доступ закрыт');
  }
  paint();
  btn.onclick=()=>{
   const peers=new Map(data.tailscale.peers.filter(p=>p.ID&&p.ID!==data.tailscale.self.ID&&!p.Expired).map(p=>[String(p.ID),p]));
   const name=id=>peers.get(id)?.HostName||'#'+id;
   const available=[...new Set([...peers.keys(),...state.readers])].sort((a,b)=>name(a).localeCompare(name(b)));
   modal('Доступ к спискам',`<p>${tr('Отмеченные устройства увидят имена, домены и IPv4 всех включённых списков и смогут запрашивать их поддомены через этот роутер.')}</p>
    <div class="pub-options">${available.map((id,i)=>`<label>
    <input type="checkbox" name="reader" value="${i}" ${state.readers.includes(id)?'checked':''}>
    <span>${E(name(id))}<small>${E(address(peers.get(id)))}${peers.get(id)?.Online?'':' · '+tr('Не в сети')}</small></span></label>`).join('')||tr('Нет доступных устройств')}</div>
    <p class="muted small">${tr('Снимите все отметки, чтобы закрыть доступ. Это не меняет обычные IP-маршруты. Разрешение сохраняется отдельно для этой сети.')}</p>`,async form=>{
     const readers=$$('[name=reader]:checked',form).map(c=>available[c.value]);
     await api('/api/list-access',{readers,revision:state.reader_revision});
     const fresh=await api('/api/public-routes');
     if(root.isConnected&&fresh.list_realm===state.list_realm){
      for(const k of ['readers','reader_revision','reader_ready'])state[k]=fresh[k];
      paint();
     }
     return '';
    });
  };
 }
 function sourceMenus(form,available,chosen){
  function activate(el){
   const id=available[Number(el.dataset.named)],box=$('[data-choices]',el);
   const all=$('[name=allRoutes]',el),refresh=$('button',el);
   let rows=[],loading=false,error='';
   function show(){
    const keys=chosen.get(id)||[];
    all.checked=!chosen.has(id);
    box.hidden=all.checked;
    refresh.hidden=all.checked;
    if(all.checked)return;
    const missing=keys.filter(k=>!rows.some(x=>x.key===k));
    box.innerHTML=rows.map((x,i)=>`<div><label><input type="checkbox" value="${E(x.key)}" ${keys.includes(x.key)?'checked':''}>
     <span>${E(x.name)}<small>${E(x.key.slice(0,6))} · ${tr('Домены')} · ${x.domains.length} · IPv4 · ${x.routes.length}</small></span></label>
     <details><summary>${tr('Домены и сети')}</summary><div class="pub-addresses">${[...x.domains,...x.routes].map(E).join('<br>')}</div></details></div>`).join('')+
     missing.map(k=>`<label><input type="checkbox" checked value="${E(k)}">${tr('Сохранённый список')} · ${E(k.slice(0,6))}</label>`).join('')+
     `<p role="status" class="muted small">${E(loading?tr('Загрузка…'):error||(!rows.length?tr('Нет доступных списков') : ''))}</p>`;
    $$('input',box).forEach(item=>item.onchange=()=>chosen.set(id,$$('input:checked',box).map(c=>c.value).sort()));
   }
   async function load(){
    if(loading||all.checked)return;
    loading=true;refresh.disabled=true;error='';show();
    try{
     const reply=await api('/api/peer-lists',{source:id,realm:data.list_realm});
     rows=reply.lists||[];
    }catch(e){error=e.message;rows=[]}
    finally{loading=false;refresh.disabled=false;if(el.isConnected)show()}
   }
   all.onchange=()=>{
    if(all.checked)chosen.delete(id);else chosen.set(id,[]);
    show();if(!all.checked&&!rows.length)load();
   };
   refresh.onclick=load;
   show();
   if(chosen.has(id))load();
  }
  $$('[data-named]',form).forEach(activate);
 }
 function draw(root,state,warnings,parse){
  let list=migrate(state);
  if(validate(list,parse)||state.catalog!==null&&(JSON.stringify(active(list))!==JSON.stringify(state.entries)||state.enabled!==!!state.entries.length)||
    !Array.isArray(state.live)||!state.live.every(x=>typeof x==='string'))throw Error(tr(incomplete));
  root.innerHTML=`<form id="public-routes-form">
   <section role="tabpanel" id="panel-dns" aria-labelledby="pub-dns"></section>
   <p class="pub-count muted small" role="status"></p>
   ${warnings.length?`<div class="note warn">${warnings.join(' ')}</div>`:''}
   <div class="form-actions"><button type="submit" class="primary">${tr('Проверить и применить')}</button>
   <button type="button" class="text-link" id="pub-reset">${tr('Отменить изменения')}</button></div>
  </form>
  ${state.reader_revision?`<div class="pub-share"><button type="button" id="share-lists">${tr('Доступ к спискам')}</button><span class="muted small" id="share-status" role="status"></span></div>`:''}`;
  shareAccess(root,state);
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
  const targets=(state.policy_choices||[]).filter(v=>v&&v.id&&v.label);
  const targetName=id=>egressLabel(id,targets.find(v=>v.id===id)?.label||id);
  function edit(i,upload=false){
   const row=list[i];
   const f=modal('Список доменных имен',`
    <p class="pub-hint">${tr('Введите доменные имена, адреса или подсети, по одному в строке. Поддомены указывайте отдельно.')}</p>
    <label>${tr('Имя списка')}<input name="labelText" maxlength="64" required value="${E(row?.name||'')}" autocomplete="off" placeholder="YouTube" autofocus></label>
    ${upload?`<input type="file" name="file" accept=".txt,text/plain" aria-label="${tr('Загрузить')}">`:''}
    <div class="pub-box-title"><strong id="list-contents">${tr('Доменные имена, IPv4/IPv6-адреса')}</strong>
    <button type="button" class="pub-clear">${tr('Очистить')}</button></div>
    <textarea aria-labelledby="list-contents" name="domains" rows="12" autocapitalize="off" spellcheck="false" required placeholder="example.org&#10;video.example.org&#10;1.1.1.1&#10;8.8.8.0/24&#10;2001:4860::/32">${E(row?.entries.join('\n')||'')}</textarea>
    <div class="pub-line-count muted small"></div>`,form=>{
     const {values,error}=parseMixed(form.elements.domains.value,parse);
     if(error)return error;
     const item={kind:'list',name:form.elements.labelText.value.trim(),entries:values,enabled:row?.enabled||false,policy:row?policyOf(row):''};
     const next=list.slice();
     next[i<0?list.length:i]=item;
     return replace(next);
   });
   const text=f.elements.domains;
   const update=()=>$('.pub-line-count',f).textContent=tr('Записей')+' · '+text.value.split(/[\n,]/).filter(s=>s.trim()).length;
   text.oninput=update;update();
   $('.pub-clear',f).onclick=()=>{text.value='';update();text.focus()};
   if(!upload)return;
   const file=f.elements.file;
   file.onchange=async()=>{
    if(!file.files[0])return;
    const btn=$('[type=submit]',f);
    file.disabled=btn.disabled=true;text.readOnly=true;
    try{
     if(file.files[0].size>300*1024)throw Error();
     text.value=new TextDecoder('utf-8',{fatal:true}).decode(await file.files[0].arrayBuffer());
     if(!f.elements.labelText.value)f.elements.labelText.value=file.files[0].name.replace(/\.txt$/i,'').slice(0,64);
     $('.error',f).textContent='';update();
    }catch{$('.error',f).textContent=tr('Нужен текстовый файл UTF-8 до 300 КБ.')}
    finally{file.disabled=btn.disabled=false;text.readOnly=false}
   };
  }
  function rule(i){
   const row=list[i];
   const eligible=list.map((r,j)=>({id:String(j),label:titleOf(r)})).filter(({id})=>Number(id)===i||!policyOf(list[id]));
   const policies=targets.map(v=>({id:v.id,label:targetName(v.id)+(v.available?'':' '+tr('— нет подключения')),disabled:!v.available}));
   const f=modal('Параметры DNS-маршрута',`<div id="pub-list"></div><div id="pub-policy"></div>
    ${check('enable',tr('Включено'),'',row?.enabled??true)}
    <p class="muted small">${tr('Политика применяется только к адресам списка для трафика из Tailscale.')}</p>`,form=>{
     const key=selected(),id=target();
     if(!key||!id)return tr('Выберите список и доступную политику.');
     const next=list.slice();
     if(i!==-1&&String(i)!==key)next[i]=withoutRule(row);
     const r=next[key];
     next[key]={...r,kind:'list',name:r.name||titleOf(r),enabled:form.elements.enable.checked,policy:id};
     return replace(next);
   });
   const selected=combo(f,'pub-list','Имя списка',eligible,row?String(i):eligible.length===1?eligible[0].id:'');
   const target=combo(f,'pub-policy','Политика',policies,row?policyOf(row):'system');
  }
  const withoutRule=r=>({...r,kind:'list',name:r.name||titleOf(r),enabled:false,policy:''});
  function paint(){
   $('.pub-count',form).textContent=tr('Записей')+' · '+size(list)+' / '+limit+(changed()?' · '+tr('Изменения не сохранены'):'');
   $('#pub-reset').hidden=!changed();
   $('[type=submit]',form).disabled=!changed()&&!state.drift&&!state.degraded&&!state.pending;
   const section=$('#panel-dns',form);
   let rules='';
   const rows=list.map((r,i)=>{
    const title=E(titleOf(r)),policy=policyOf(r);
    const v6=r.entries.filter(v=>v.includes(':')).length,v4=r.entries.filter(v=>v.includes('/')&&!v.includes(':')).length;
    if(policy){
     const choice=targets.find(v=>v.id===policy);
     rules+=`<tr><td><label class="check-row"><input type="checkbox" aria-label="${tr('Включено')} · ${title}" data-enable="${i}" ${r.enabled?'checked':''}></label></td>
      <td><button type="button" class="text-link" data-rule="${i}">${title}</button></td>
      <td data-label="${tr('Политика')}">${E(targetName(policy))} ${choice?.available?'':tr('— нет подключения')}</td>
      <td><button type="button" class="text-link" data-unlink="${i}" aria-label="${tr('Удалить правило')} · ${title}">${tr('Удалить')}</button></td></tr>`;
    }
    return `<tr>
     <td><button type="button" class="text-link" data-edit="${i}">${title}</button></td>
     <td data-label="${tr('Доменные имена')}">${r.entries.length-v4-v6}</td>
     <td data-label="IPv4">${v4}</td><td data-label="IPv6">${v6}</td>
     <td><div class="pub-tools"><button type="button" class="text-link" data-export="${i}" aria-label="${tr('Сохранить в файл')} · ${title}">${tr('Скачать')}</button>
      <button type="button" class="text-link" data-remove="${i}" aria-label="${tr('Удалить')} · ${title}">${tr('Удалить')}</button></div></td></tr>`;
   }).join('');
   const free=list.some(r=>!policyOf(r));
   section.innerHTML=`<h2>${tr('Списки доменных имен')}</h2>
    <div class="pub-tools"><button type="button" class="primary" data-add="dns"><span aria-hidden="true">＋</span> ${tr('Добавить')}</button>
    <button type="button" data-import>${tr('Загрузить')}</button></div>
    ${table(['Имя','Доменные имена','IPv4-адреса','IPv6-адреса','Управление'],rows,'Нет списков доменных имён')}
    <div id="egress-section"><h2>${tr('Правила маршрутизации')}</h2>
    <div class="pub-tools"><button type="button" class="primary" data-add="rule" ${free&&targets.length?'':'disabled'}><span aria-hidden="true">＋</span> ${tr('Добавить')}</button></div>
    ${table(['Включено','Имя списка','Политика','Управление'],rules,rows?'Нет правил. Выберите список и политику для публикации.':'Сначала добавьте список доменных имён.')}
    ${targets.length?'':`<p class="error">${tr('Не удалось получить политики роутера. Обновите страницу.')}</p>`}
    <p class="muted small">${tr('Публикуются только IPv4. IPv6 сохраняется в списке. Сайты с общим IP тоже могут сменить маршрут.')}</p></div>`;
   $('[data-add=dns]',section).onclick=()=>edit(-1);
   $('[data-import]',section).onclick=()=>edit(-1,true);
   $('[data-add=rule]',section).onclick=()=>rule(-1);
   for(const b of $$('[data-rule]',section))b.onclick=()=>rule(Number(b.dataset.rule));
   for(const b of $$('[data-unlink]',section))b.onclick=()=>{
    const i=Number(b.dataset.unlink);
    modal('Удалить правило?',`<p>${E(titleOf(list[i]))} · ${tr('Список сохранится.')}</p>`,()=>replace(list.map((r,j)=>i===j?withoutRule(r):r)),'Удалить');
   };
   $$('[data-edit]',form).forEach(b=>b.onclick=()=>edit(Number(b.dataset.edit)));
   $$('[data-export]',form).forEach(b=>b.onclick=()=>download(titleOf(list[b.dataset.export]).replace(/[^\p{L}\p{N}.-]+/gu,'-')+'.txt',list[b.dataset.export].entries.join('\n')));
   $$('[data-remove]',form).forEach(b=>b.onclick=()=>{
    const i=Number(b.dataset.remove),row=list[i];
    modal('Удалить список?',`<p>${E(titleOf(row))}</p>${policyOf(row)?`<p>${tr('Связанное правило также будет удалено.')}</p>`:''}`,()=>replace(list.filter((_,idx)=>idx!==i)),'Удалить');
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
  const filters=new Map(Object.entries(state.public_lists||{})),dns=new Set(state.public_dns||[]);
  const order=map=>[...map].sort(([a],[b])=>a.localeCompare(b));
  const snapshot=()=>JSON.stringify([order(draft),order(filters),[...dns].sort()]);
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
    const sources=ids===undefined?tr('Как в режиме доступа'):ids.length?ids.map(id=>name(id)+(filters.get(row)?.[id]?' · '+tr('Списков')+' '+filters.get(row)[id].length:'')).join(', '):tr('Не принимать');
    return `<tr><td><button type="button" data-client="${i}" class="text-link">${E(ip)}</button><small>${E(mac)}</small></td>
     <td>${E(sources)}${dns.has(row)?'<small>DNS · 42588</small>':''}</td><td><button type="button" class="text-link" data-client="${i}" aria-label="${tr('Изменить')} · ${E(ip)}">${tr('Изменить')}</button></td></tr>`;
   }).join('');
   $('#pub-receivers',form).innerHTML=table(['Устройство в локальной сети','Источники маршрутов','Управление'],rows,'');
   $$('[data-client]',form).forEach(b=>b.onclick=()=>assign(devices[b.dataset.client]));
   $('[type=submit]',form).disabled=!changed();
   $('#receiver-reset').hidden=!changed();
  }
  function assign(single){
   const ids=draft.get(single)||[],chosen=new Map(Object.entries(filters.get(single)||{}));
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
    <div class="pub-options" id="pub-sources">${available.map((id,i)=>`<div><label>
      <input type="checkbox" name="peer" value="${E(id)}" ${ids.includes(id)?'checked':''}>
      <span>${E(name(id))}<small>${E(address(peers.get(id)))}${peers.get(id)?.Online?'':' · '+tr('Не в сети')}</small></span></label>
      ${data.list_realm?`<div class="pub-named" data-named="${i}" hidden><label><input type="checkbox" name="allRoutes" checked>${tr('Все маршруты источника')}</label>
      <div data-choices hidden></div><button type="button" class="text-link">${tr('Обновить списки')}</button></div>`:''}</div>`).join('')||tr('Нет доступных устройств')}</div>
    <div id="pub-extra-dns" hidden>
    <label><input type="checkbox" name="listDNS" ${dns.has(single)?'checked':''}> ${tr('Отвечать на DNS-запросы для выбранных списков')}</label>
    <p class="muted small">${tr('Дополнительно для клиентов LAN с отдельным DNS. Настройте пересылку только выбранных доменов на локальный адрес этого роутера, порт 42588 (UDP или TCP). Обычный DNS не изменится.')}</p>
    </div>
    <p class="muted small" role="status" id="pub-count"></p>`,form=>{
    const clients=targets(),mode=form.elements.source.value;
    if(!clients.length||!mode)return 'Выберите устройства и режим приёма.';
    const picked=$$('[name=peer]:checked',form).map(c=>c.value).sort();
    if(mode==='peers'&&(!picked.length||picked.length>64))return 'Выберите от 1 до 64 источников.';
    const restricted=mode==='peers'?picked.filter(id=>chosen.has(id)):[];
    if(restricted.length>8||restricted.some(id=>!chosen.get(id).length))return 'Отметьте хотя бы один список для каждого выбранного источника.';
    const next=Object.fromEntries(restricted.map(id=>[id,chosen.get(id)]));
    for(const row of clients){
     if(restricted.length)filters.set(row,next);else filters.delete(row);
     if(restricted.length&&form.elements.listDNS.checked)dns.add(row);else dns.delete(row);
     if(mode==='follow')draft.delete(row);
     else draft.set(row,mode==='off'?[]:picked);
    }
    paint();return '';
   });
   sourceMenus(f,available,chosen);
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
    $$('[data-named]',f).forEach(el=>{el.hidden=!$('[name=peer]',el.parentElement).checked});
    $('#pub-extra-dns',f).hidden=mode.value!=='peers'||!$$('[name=peer]:checked',f).some(item=>chosen.has(item.value));
    $('#pub-count').textContent=tr('Устройств в группе')+' · '+targets().length+' / '+devices.length;
   }
   f.onchange=update;update();
  }
  $('#pub-assign').onclick=()=>assign(null);
  $('#receiver-reset').onclick=()=>{
   draft.clear();filters.clear();
   const [original,selections,clients]=JSON.parse(initial);
   dns.clear();for(const row of clients)dns.add(row);
   for(const [row,ids] of original)draft.set(row,ids);
   for(const [row,selection] of selections)filters.set(row,selection);
   paint();
  };
  form.onsubmit=e=>{
   e.preventDefault();
   const params={};
   for(const k of ['mode','bridges','devices','grants','device_modes','subnets','peer_grants','limits'])if(state[k]!=null)params[k]=state[k];
   params.public_sources=Object.fromEntries(draft);
   if(filters.size||state.public_lists)params.public_lists=Object.fromEntries(filters);
   if(dns.size||state.public_dns)params.public_dns=[...dns].sort();
   if(changed())plan('lan_access',params,revision,editor);
  };
  paint();
 }
 return {view,bind,draw,receive,matches,focus};
})();
