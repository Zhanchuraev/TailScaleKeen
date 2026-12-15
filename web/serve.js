'use strict';

// The daemon owns the configuration. The UI holds only this page's draft and
// the revision it was based on. Review and apply go through normal panel jobs.
let serveTab='router';
const serveText=(ru,en)=>panelLanguage==='en'?en:ru;
const serveProtocols={http:'HTTP',https:'HTTPS',tcp:'TCP','tls-terminated-tcp':'TLS → TCP'};
function serveView(){
 const t=serveText;
 return intro(uiText("Порты и сервисы"),t('Откройте доступ к локальным приложениям роутера для устройств в сети Tailscale. Serve не открывает порты в интернете.','Share local applications on this router with devices in your Tailscale network. Serve rules are private to the tailnet.'))+
 `<div class="serve-tabs" role="group" aria-label="${uiText('Порты и сервисы')}">
 <button data-serve-tab="router">${t('Роутер','Router')}</button><button data-serve-tab="services">${t('Сервисы','Services')}</button>
 </div><section id="serve-content" aria-live="polite"></section>`;
}
function serveControl(action,id,label,shape,disabled=false){
 const drawing=shape==='edit'?'<path d="M4 20l5-1 12-12-4-4L5 15zM14 6l4 4"/>':
 shape==='remove'?'<path d="M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7m4-7v7"/>':'';
 const graphic=drawing?`<svg viewBox="0 0 24 24" class="icon" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round">${drawing}</svg>`:icon('copy');
 return `<button type="button" class="icon-button" data-serve="${action}" data-id="${id}" title="${E(label)}" aria-label="${E(label)}" ${disabled?'disabled':''}>${graphic}</button>`;
}
function serveList(s){
 const t=serveText, named=serveTab==='services';
 const disabled=!s.supported||(named&&(!s.tagged||!s.services_supported));
 const note=named?t('Сначала создайте сервис и укажите порт в консоли Tailscale. Для публикации нужны тег на роутере и одобрение сети.','Define the service and its port in the Tailscale console first. Hosting requires a tagged router and tailnet approval.'):
 t('Укажите порт в сети Tailscale и локальный порт приложения, например nginx.','Choose the tailnet port and the local port of your application, such as nginx.');
 const issues=[...s.warnings];
 if(named&&!s.services_supported)issues.push(t('Проверьте поддержку Services в клиенте и наличие домена MagicDNS.','Check that your client supports Services and that a MagicDNS suffix is available.'));
 if(named&&!s.tagged)issues.push(t('У роутера нет тега. Для обычной переадресации откройте вкладку «Роутер».','This router is untagged. Use the Router tab for ordinary port forwarding.'));
 if(named&&data.tailscale.prefs.ControlURL&&!/^https:\/\/(controlplane|login)\.tailscale\.com\/?$/.test(data.tailscale.prefs.ControlURL))issues.push(t('Подключён свой сервер управления. Возможность использовать именованные сервисы зависит от его поддержки Tailscale Services.','You are using a custom control server. Named services depend on its support for Tailscale Services.'));
 const items=s.rules.map((r,i)=>({...r,i})).filter(r=>!!r.service===named);
 const rows=items.map(r=>{
  const svc=s.services.find(v=>v.service===r.service);
  const readonly=!r.editable||!s.supported;
  const paused=svc&&!svc.advertised;
  const tls=['https','tls-terminated-tcp'].includes(r.protocol);
  const drainFirst=svc?.advertised&&items.filter(v=>v.service===r.service).length===1;
  const reason=r.reason?panelMessage(r.reason):drainFirst?t('Для удаления последнего правила приостановите сервис.','Pause the service before removing its last rule.'):
   tls&&!s.https_supported?t('Сертификаты недоступны.','Certificates unavailable.'):'';
  const address=r.address||[r.service,r.port,r.path].filter(Boolean).join(' ');
  return `<tr><td><div class="serve-endpoint"><span>${E(address)}</span>${r.address?serveControl('copy',r.i,t('Копировать адрес','Copy address')+' '+address):''}</div>
   ${r.public?'<span class="status-badge warn">Funnel</span>':''}
   ${reason?`<small>${E(reason)}</small>`:''}</td>
   <td>${E(serveProtocols[r.protocol]||r.protocol)} · ${E(r.port)}</td><td>${E(r.target||'—')}</td>
   <td><div class="serve-tools">${readonly?`<small>${t('Только чтение','Read only')}</small>`:
    serveControl('edit',r.i,t('Изменить','Edit')+' '+address,'edit',paused||(named&&!s.tagged)||(tls&&!s.https_supported))+
    serveControl('remove',r.i,t('Удалить','Delete')+' '+address,'remove',drainFirst)}</div></td></tr>`;
 }).join('');
 const hosts=named?s.services.map((v,i)=>`<div class="serve-host"><strong>${E(v.service)}</strong>
 <span class="status-badge ${!v.advertised?'':v.approved?'good':'warn'}">${!v.advertised?t('Приостановлен','Paused'):v.approved?t('Одобрен','Approved'):t('Одобрение не подтверждено','Approval unconfirmed')}</span>
 ${v.editable&&s.supported?`<button data-serve="${v.advertised?'drain':'advertise'}" data-id="${i}" ${!v.advertised&&!s.tagged?'disabled':''}>${v.advertised?t('Приостановить','Pause'):t('Объявить','Advertise')}</button>`:''}</div>`).join(''):'';
 return `<h2>${named?t('Именованные сервисы','Named services'):t('Правила переадресации','Port forwarding rules')}</h2>
 <p class="serve-hint">${note} <a rel="noopener noreferrer" target="_blank" href="https://tailscale.com/docs/${named?'features/tailscale-services':'reference/tailscale-cli/serve'}">${t('Подробнее','Learn more')} ↗</a></p>
 ${issues.map(w=>`<p class="note">${E(panelMessage(w))}</p>`).join('')}
 <div class="actions"><button data-serve="new" class="primary" ${disabled?'disabled':''}><span aria-hidden="true">＋</span> ${t('Добавить правило','Add rule')}</button>
 <button data-serve="reload">${t('Обновить','Refresh')}</button></div>
 <div id="serve-edit"></div>${hosts}
 <div class="table-wrap"><table class="table serve-table"><thead><tr><th>${t('Адрес в сети Tailscale','Tailnet address')}</th><th>${t('Протокол и порт','Protocol and port')}</th><th>${t('Локальный адрес','Local target')}</th><th aria-label="${t('Действия','Actions')}"></th></tr></thead>
 <tbody>${rows||`<tr><td class="serve-empty" colspan="4">${named?t('Нет настроенных сервисов','No services configured'):t('Нет правил переадресации','No port forwarding rules')}</td></tr>`}</tbody></table></div>`;
}

function serveEditor(s,rule,close){
 const t=serveText, named=serveTab==='services', locked=rule?'disabled':'';
 const box=$('#serve-edit');
 box.innerHTML=`<form id="serve-form">
 <h3>${rule?t('Изменение правила','Edit rule'):t('Новое правило','New rule')}</h3>
 <div class="serve-fields">
 ${named?`<label>${t('Имя сервиса','Service name')}<input name="service" ${locked} required maxlength="67" placeholder="svc:web" autocapitalize="off" spellcheck="false" value="${E(rule?.service||'')}" list="serve-names"></label>
 <datalist id="serve-names">${s.services.filter(v=>v.advertised&&v.editable).map(v=>`<option value="${E(v.service)}"></option>`).join('')}</datalist>`:''}
 <label>${t('Протокол','Protocol')}<select name="protocol" ${locked}>${Object.entries(serveProtocols).map(([v,label])=>`<option value="${v}" ${rule?.protocol===v?'selected':''} ${(v==='https'||v==='tls-terminated-tcp')&&!s.https_supported?'disabled':''}>${label}</option>`).join('')}</select></label>
 <label>${t('Входной порт','Listening port')}<input name="port" type="number" inputmode="numeric" min="1" max="65535" required ${locked} value="${E(rule?.port||80)}"></label>
 <label>${t('Путь','Path')}<input name="path" maxlength="256" spellcheck="false" ${locked} value="${E(rule?.path||'/')}"></label>
 <label class="serve-target">${t('Локальный адрес','Local target')}<input name="target" required maxlength="320" spellcheck="false" autocapitalize="off" placeholder="8080" value="${E(rule?.target||'')}"></label>
 </div>
 <p class="muted small">${t('Введите порт приложения или локальный адрес, например 127.0.0.1:8080. Доступ получают устройства, которым это разрешено политикой сети.','Enter an application port or loopback address, such as 127.0.0.1:8080. Access is subject to tailnet policy.')}</p>
 ${!s.https_supported?`<p class="muted small">${t('Для HTTPS и TLS → TCP нужны сертификаты Tailscale.','HTTPS and TLS → TCP require Tailscale certificates.')}</p>`:''}
 <div class="serve-preview"><output></output></div>
 <div class="actions"><button type="submit" class="primary">${t('Проверить','Review')}</button><button type="button" data-serve="cancel">${t('Отмена','Cancel')}</button></div>
 </form>`;
 const form=$('#serve-form'),f=form.elements;
 decorateFields(form);
 function params(){
  const raw=f.service?.value.trim()||'',protocol=f.protocol.value;
  return {operation:rule?'update':'add',revision:s.revision,service:raw&&!raw.startsWith('svc:')?'svc:'+raw:raw,protocol,
   port:Number(f.port.value),path:protocol.startsWith('http')?f.path.value.trim()||'/':'',target:f.target.value.trim()};
 }
 const snapshot=()=>JSON.stringify(params());
 let baseline=snapshot();
 const editor={snapshot,changed:()=>baseline!==snapshot(),saved:value=>{baseline=value;}};
 settingsEditors.set('serve',editor);
 function preview(){
  const p=params(),web=p.protocol.startsWith('http');
  f.path.closest('label').hidden=!web;
  const host=named?(p.service||'svc:web').slice(4)+'.'+s.magic_dns_suffix:s.dns_name;
  const port=(p.protocol==='http'&&p.port===80)||(p.protocol==='https'&&p.port===443)?'':':'+(p.port||'…');
  const target=/^\d+$/.test(p.target)?'127.0.0.1:'+p.target:p.target;
  $('output',form).textContent=(web?p.protocol+'://':'')+host+port+p.path+' → '+(target||'…');
 }
 form.oninput=preview;
 f.protocol.onchange=()=>{
  if(f.port.value==='80'&&f.protocol.value==='https')f.port.value='443';
  else if(f.port.value==='443'&&f.protocol.value==='http')f.port.value='80';
  preview();
 };
 preview();
 form.onsubmit=async e=>{
  e.preventDefault();
  const button=$('[type=submit]',form);
  button.disabled=true;
  try{await plan('serve',params(),undefined,editor);}finally{button.disabled=false;}
 };
 $('[data-serve=cancel]',form).onclick=()=>{close();$('[data-serve=new]')?.focus();};
 (rule?f.target:named?f.service:f.protocol).focus();
}
async function bindServe(){
 const t=serveText,root=$('#serve-content');
 if(!root)return;
 const tabs=$$('[data-serve-tab]');
 let state;
 function close(){
  settingsEditors.delete('serve');
  $('#serve-edit',root)?.replaceChildren();
 }
 function discard(){
  if(settingsEditors.get('serve')?.changed()&&!window.confirm(t('Сбросить изменения в правиле?','Discard changes to this rule?')))return false;
  close();
  return true;
 }
 function select(){
  tabs.forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.serveTab===serveTab)));
  if(state)root.innerHTML=serveList(state);
 }
 tabs.forEach(b=>b.onclick=()=>{
  if(serveTab===b.dataset.serveTab||!discard())return;
  serveTab=b.dataset.serveTab;
  select();
 });
 root.onclick=e=>{
  const b=e.target.closest('button[data-serve]');
  if(!b||b.disabled)return;
  const op=b.dataset.serve,i=Number(b.dataset.id);
  if(op==='reload'){if(discard())void bindServe();return;}
  if(!state||op==='cancel')return;
  const r=state.rules[i];
  if(op==='copy'){void copyAddress(r.address,b);return;}
  if(!discard())return;
  if(op==='new'||op==='edit'){serveEditor(state,r,close);return;}
  if(op==='remove'){
   const {service,protocol,port,path}=r;
   void plan('serve',{operation:op,revision:state.revision,service,protocol,port,path});
  }else if(op==='drain'||op==='advertise'){
   void plan('serve',{operation:op,revision:state.revision,service:state.services[i].service});
  }
 };
 select();
 root.textContent=t('Чтение правил Tailscale…','Reading Tailscale rules…');
 try{
  state=await api('/api/serve');
  if(root.isConnected)select();
 }catch(e){
  if(root.isConnected)root.innerHTML=`<p class="error" role="alert">${E(e.message)}</p><button data-serve="reload">${t('Повторить','Try again')}</button>`;
 }
}
