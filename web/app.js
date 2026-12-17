'use strict';
const $=(s,r=document)=>r.querySelector(s), $$=(s,r=document)=>[...r.querySelectorAll(s)];
const E=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let session={}, data=null, page='overview', query='', activeJob=null, pendingPlan=null, refreshBusy=null, credentialsBusy=false, activeDevice=null;
let lanDraft=null, preparingPlan=false;
const pages={profiles:uiText("Профили подключения"),monitor:uiText("Состояние сети"),serve:uiText("Порты и сервисы"),awg:'AmneziaWG',overview:uiText("Системный монитор"),exit:uiText("Выход в интернет"),peers:uiText("Клиенты"),files:uiText("Файлы"),routes:uiText("Подсети и DNS"),xkeen:'XKeen',routing:uiText("Карта маршрутов"),'lan-access':uiText("Доступ устройств"),native:uiText("Подключение Keenetic"),diagnostics:uiText("Диагностика"),logs:uiText("Журналы"),backups:uiText("Резервные копии"),system:uiText("Клиент и панель")};
const labels={accept_dns:uiText("Принимать DNS с сервера"),accept_routes:uiText("Принимать маршруты подсетей"),allow_lan:uiText("Доступ к своей LAN при использовании внешнего Exit node"),shields_up:uiText("Блокировать входящие подключения"),ssh:'Tailscale SSH',webclient:uiText("Встроенный веб-клиент"),snat:uiText("SNAT подсетей"),stateful:uiText("Фильтрация соединений")};
async function api(url,body){
 const opt={headers:{},credentials:'same-origin',signal:AbortSignal.timeout(45000)};
 if(body!==undefined){opt.method='POST';opt.headers={'Content-Type':'application/json','X-CSRF-Token':session.csrf||''};opt.body=JSON.stringify(body)}
 let r;try{r=await fetch(url,opt)}catch(error){if(['AbortError','TimeoutError'].includes(error.name))throw Error(uiText("Роутер не ответил вовремя. Проверьте состояние операции перед повтором."));throw Error(uiText("Нет связи с панелью. Проверьте подключение к роутеру."))}
 let d;try{d=await r.json()}catch{throw Error(uiText("Роутер вернул неполный ответ. Проверьте соединение."))}
 if(!r.ok){if(r.status===401&&!url.endsWith('/login')&&!credentialsBusy&&session.authenticated){session.authenticated=false;void boot()}const error=Error(panelMessage(d.error)||uiText("Не удалось выполнить запрос"));error.status=r.status;throw error}
 return d
}
function toast(text,bad=false){const p=document.createElement('div');p.className='toast'+(bad?' bad':'');p.textContent=text;$('#toasts').append(p);setTimeout(()=>p.remove(),6500)}
function date(t){return t?new Date(t*1000).toLocaleString(panelLocale,{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'—'}
function bytes(n){n=Number(n)||0;const a=[uiText("Б"),uiText("КБ"),uiText("МБ"),uiText("ГБ"),uiText("ТБ")];let i=0;while(n>=1000&&i<4){n/=1000;i++}return n.toLocaleString(panelLocale,{maximumSignificantDigits:3})+' '+a[i]}
function duration(n){if(!Number.isFinite(n)||n<0)return '—';return Math.floor(n/86400)+` ${uiText("д")} `+Math.floor(n%86400/3600)+` ${uiText("ч")}`}
function stateLabel(s){return {Running:uiText("Подключён"),Stopped:uiText("Отключён"),NeedsLogin:uiText("Нужен вход"),NeedsMachineAuth:uiText("Нужно одобрение"),Starting:uiText("Подключение"),NoState:uiText("Не настроен"),Unavailable:uiText("Недоступен")}[s]||s}
function connectionLabel(s){
 return s.backend_state==='Running'&&!s.online?uiText("Не в сети"):stateLabel(s.backend_state);
}
function showConnection(label,good){
 for(const badge of $$('#live-state,#overview-state')){
  if(badge.textContent!==label)badge.textContent=label;
  badge.className='status-badge '+(good?'good':'warn');
  badge.hidden=good&&badge.id==='live-state';
 }
}
let lastUpdateText='';
function status(){
 renderAWGTrial(data.awg_trial);
 const s=data.tailscale;
 $('#connection-warning').hidden=true;
 showConnection(connectionLabel(s),s.backend_state==='Running'&&s.online);
 lastUpdateText=uiText("Обновлено")+' '+new Date().toLocaleTimeString(panelLocale);
 const stamp=$('#last-update');
 if(stamp)stamp.textContent=lastUpdateText;
}
function showUnavailable(message){
 panelMonitor.unavailable();
 showConnection(uiText("Нет ответа"),false);
 const warning=$('#connection-warning');
 if(!warning.hidden)return;
 warning.hidden=false;
 $('span',warning).textContent=message===uiText("Нет связи с панелью. Проверьте подключение к роутеру.")?
  uiText("Нет связи с панелью. Показаны последние полученные данные."):message;
 const retry=$('button',warning);
 retry.textContent=uiText("Проверить ещё раз");
 // Recheck the connection without reloading the active editor.
 retry.onclick=async()=>{
  retry.disabled=true;
  try{await refresh(false)}finally{retry.disabled=false}
 };
}
function intro(title,description,buttons='',titleAction=''){
 const heading=`<h1>${E(title)}</h1>`;
 return `<div class="page-intro"><div>${titleAction?`<div class="title-row">${heading}${titleAction}</div>`:heading}<p>${E(description)}</p></div>${buttons?`<div class="actions">${buttons}</div>`:''}</div>`}
function check(key,title,description,value){return `<label class="check-row"><span>${E(title)}<small>${E(description)}</small></span><input type="checkbox" name="${E(key)}" ${value?'checked':''}></label>`}
function pairs(items){return '<dl class="definition">'+items.map(([k,v])=>`<dt>${E(k)}</dt><dd>${v}</dd>`).join('')+'</dl>'}
function address(n){return (n?.TailscaleIPs||[]).find(x=>!x.includes(':'))||(n?.TailscaleIPs||[])[0]||'—'}
function selectedExit(){const s=data.tailscale;return s.peers.find(n=>n.ID===s.prefs.ExitNodeID)}
function goodBadge(online){return `<span class="state-dot ${online?'online':''}"></span>${online?uiText("В сети"):uiText("Не в сети")}`}
function health(){return data.tailscale.health.map(x=>`<div class="alert">${E(x)}</div>`).join('')}
const policyHook=(()=>{
 const fix='policy-hook-fix',restore='policy-hook-restore';
 const handles=action=>action===fix||action===restore;
 function notice(){
  if(data.policy_hook?.state!=='risk')return '';
  return `<div id="policy-hook-warning" class="note warn">${uiText("При обновлении правил сети возможны задержки из-за ожидания Exit Node.")} <a href="#diagnostics">${uiText("Открыть диагностику")}</a></div>`;
 }
 function view(){
  return `<section class="surface" id="policy-hook" aria-labelledby="policy-hook-title">
   <div class="section-heading"><h2 id="policy-hook-title">${uiText("Обновление правил сети")}</h2>
    <button id="check-policy-hook" type="button">${uiText("Проверить ещё раз")}</button></div>
   <div id="policy-hook-result" role="status" aria-atomic="true"></div>
   <button id="policy-hook-action" type="button" hidden></button>
  </section>`;
 }
 function show(hook){
  const result=$('#policy-hook-result'),button=$('#policy-hook-action');
  if(!result||$('#check-policy-hook').disabled)return;
  const revision=typeof hook?.revision==='string'&&hook.revision.trim()?hook.revision:null;
  let tone='',label=uiText("Нет данных"),info=uiText("Не удалось проверить обработчик. Панель не будет менять файлы."),action=null;
  switch(hook?.state){
   case 'clear':
    tone='good';label=uiText("В порядке");info=uiText("Обработчик с ожиданием Exit Node не обнаружен.");break;
   case 'protected':
    tone='good';label=uiText("В порядке");info=uiText("Правила обновляются без ожидания Exit Node.");break;
   case 'risk':
    tone='warn';label=uiText("Возможны задержки");
    info=uiText("При обновлении правил старый обработчик 95 перезапускает S07 и ждёт Exit Node.");
    if(Number.isSafeInteger(hook.wait_seconds)&&hook.wait_seconds>0)info+=' '+uiText("Время ожидания до {seconds} с.").replace('{seconds}',hook.wait_seconds);
    if(hook.can_fix===true&&revision){
     action=fix;
     info+=' '+uiText("Панель сохранит копию и заменит только обработчик 95 на этом роутере. S07 останется без изменений. VPN не перезапустится.");
    }else info+=' '+uiText("Этот вариант требует ручной проверки.");
    break;
   case 'repaired':
    tone='good';label=uiText("Исправлено");info=uiText("Правила обновляются без ожидания Exit Node.");
    if(hook.can_restore===true&&revision){
     action=restore;
     info+=' '+uiText("При восстановлении вернётся старый обработчик с ожиданием. Копия сохранится.");
    }
    break;
   case 'changed':
    tone='warn';label=uiText("Проверьте");info=uiText("Файлы изменились после создания копии или недоступны. Восстановление заблокировано. Проверьте обработчики 95 и S07 вручную.");break;
  }
  const content=`<span class="status-badge ${tone}">${label}</span> ${info}`;
  if(result.innerHTML!==content)result.innerHTML=content;
  button.hidden=!action;
  button.classList.toggle('primary',action===fix);
  button.textContent=action===fix?uiText("Исправить обработчик"):action===restore?uiText("Восстановить из копии"):'';
  // Use only the revision from the check displayed to the user.
  button.onclick=action?()=>plan(action,{hook_revision:revision}):null;
 }
 async function recheck(){
  const check=$('#check-policy-hook');
  if(!check||check.disabled||!session.authenticated)return;
  check.disabled=true;check.textContent=uiText("Проверяю…");
  $('#policy-hook-action').hidden=true;
  let hook;
  try{
   hook=await api('/api/policy-hook');
   if(check.isConnected)data.policy_hook=hook;
  }catch(error){if(check.isConnected)toast(error.message,true)}
  finally{
   check.disabled=false;check.textContent=uiText("Проверить ещё раз");
   if(check.isConnected)show(hook);
  }
 }
 function bind(){
  show(data.policy_hook);
  $('#check-policy-hook').onclick=()=>{if(!preparingPlan)void recheck()};
 }
 return {notice,view,bind,show,handles,recheck};
})();
let updateNotices=null, noticeRequest=null, nextNoticeCheck=0;

const awgTagPattern=/^v(?:0|[1-9]\d{0,3})(?:\.(?:0|[1-9]\d{0,3})){2}(?:-r[1-9]\d{0,5})?$/;
function awgNotes(tag){
 if(!awgTagPattern.test(tag))return '';
 return `<a data-update-notes="client" href="https://github.com/LiuTangLei/tailscale/releases/tag/${tag}" target="_blank" rel="noopener noreferrer" aria-label="${uiText("Список изменений")} · Tailscale-AWG ${tag}">${uiText("Список изменений")}</a>`;
}
function awgNotice(info){
 if(info?.status&&info.status!=='ok'||!awgTagPattern.test(info?.current)||!awgTagPattern.test(info?.latest))return uiText("Не удалось проверить версию");
 if(info.blocked)return `${E(info.latest)} · ${uiText("Выпуск ещё не проверен в этой версии панели. Установка недоступна.")}`;
 if(info.available)return `${E(info.current)} → ${E(info.latest)}`;
 return `${uiText("Актуальная сборка Tailscale-AWG")} ${E(info.current)}.`;
}

function updateNoticeRows(){
 if(!updateNotices)return '';
 const rows=[];
 let updates=0;
 let retry=false;
 for(const component of ['client','panel']){
  const info=updateNotices[component];
  const client=component==='client';
  const awg=client&&data.client_channel==='awg';
  const sameChannel=!client||awg===(info?.channel==='awg');
  const name=awg?'Tailscale-AWG':client?uiText("Клиент Tailscale"):uiText("Панель TailscaleKeen");
  let description,button='',notes='';
  if(sameChannel&&awg&&info?.status==='ok'&&info.current===data.client_release&&awgTagPattern.test(info.current)&&awgTagPattern.test(info.latest)){
   if(!info.available&&!info.blocked)continue;
   description=awgNotice(info);
   notes=awgNotes(info.latest);
   if(info.available&&!info.blocked&&info.current!==info.latest){
    updates++;
    button=`<button type="button" data-update-action="update_awg">${uiText("Обновить Tailscale-AWG")}</button>`;
   }
  }else if(sameChannel&&!awg&&info?.status==='ok'){
   if(!info.available||!info.latest)continue;
   const repair=client&&info.current===info.latest;
   if(!repair)updates++;
   if(!repair && /^\d{1,4}(?:\.\d{1,4}){2}$/.test(info.latest)){
    const url=client?'https://tailscale.com/changelog':
     'https://github.com/Zhanchuraev/TailscaleKeen/releases/tag/v'+info.latest;
    const label=uiText("Список изменений");
    notes=`<a data-update-notes="${component}" href="${url}" target="_blank" rel="noopener noreferrer" aria-label="${E(label+' · '+name+' '+info.latest)}">${label}</a>`;
   }
   description=repair?`${E(info.latest)} · ${uiText("Требуется восстановление клиента")}`:
    info.current?`${E(info.current)} → ${E(info.latest)}`:`${uiText("Доступная версия")} ${E(info.latest)}`;
   const label=client?(repair?uiText("Восстановить клиент"):info.current?uiText("Обновить клиент"):uiText("Установить клиент")):uiText("Обновить панель");
   button=`<button type="button" data-update-action="${client?'update_client':'update_panel'}">${label}</button>`;
  }else{
   retry=true;
   description=uiText("Не удалось проверить версию");
   if(info?.status==='stale'&&info.checked_at)description+=` · ${uiText("Последняя проверка")} ${E(date(info.checked_at))}`;
  }
  rows.push(`<li data-update-component="${component}"><div><strong>${name}</strong><span>${description}</span>${notes}</div>${button}</li>`);
 }
 if(!rows.length)return '';
 const title=updates>1?uiText("Доступны обновления"):updates===1?uiText("Доступно обновление"):uiText("Проверка обновлений");
 return `<section class="update-notice" aria-labelledby="update-notice-title"><h2 id="update-notice-title">${title}</h2><ul>${rows.join('')}</ul>${retry?`<button type="button" data-retry-updates>${uiText("Проверить ещё раз")}</button>`:''}</section>`;
}

function resetUpdateNotices(){
 updateNotices=null;
 noticeRequest=null;
 nextNoticeCheck=0;
}

async function loadUpdateNotices(fresh=false){
 if(!session.authenticated||noticeRequest||(!fresh&&Date.now()<nextNoticeCheck))return;
 const request=api('/api/update-notices'+(fresh?'?fresh=1':''));
 noticeRequest=request;
 let result;
 try{result=await request;}catch{result={};}
 if(request!==noticeRequest)return;
 noticeRequest=null;
 if(!session.authenticated)return;
 updateNotices=result||{};
 const note=$('#update-info');
 if(note&&data.client_channel==='awg'&&updateNotices.client?.channel==='awg'&&updateNotices.client.current===data.client_release&&!$('#check-update')?.disabled)showAWGRelease(note,updateNotices.client);
 const complete=['client','panel'].every(component=>updateNotices[component]?.status==='ok');
 nextNoticeCheck=Date.now()+(complete?900000:60000);
 const host=$('#update-notices');
 if(host){
  const active=host.contains(document.activeElement)?document.activeElement:null;
  host.innerHTML=updateNoticeRows();
  if(active){
   const next=active.hasAttribute('data-update-notes')?
    $$('[data-update-notes]',host).find(link=>link.dataset.updateNotes===active.dataset.updateNotes):
    $$('button',host).find(button=>button.dataset.updateAction===active.dataset.updateAction);
   (next||$('button',host)||$('#refresh')||$('#main')).focus({preventScroll:true});
  }
 }
}

async function onUpdateNoticeClick(event){
 const button=event.target.closest('button');
 if(!button||button.getAttribute('aria-busy')==='true')return;
 button.setAttribute('aria-busy','true');
 button.setAttribute('aria-disabled','true');
 try{
  if(button.hasAttribute('data-retry-updates'))await loadUpdateNotices(true);
  else if(button.dataset.updateAction==='update_panel'&&panelUpdateTask)openUpdateStatus();
  else if(button.dataset.updateAction)await plan(button.dataset.updateAction);
 }finally{button.removeAttribute('aria-busy');button.removeAttribute('aria-disabled');}
}
function jobRows(){return (data.jobs||[]).slice(0,5).map(j=>`<li><button class="job-link" data-job="${E(j.id)}">${E(panelMessage(j.label))}</button><span class="muted">${j.state==='done'?uiText("Готово"):j.state==='error'?uiText("Ошибка"):j.state==='interrupted'?uiText("Прервано"):uiText("Выполняется")}</span></li>`).join('')||`<li class="muted">${uiText("Операций пока нет")}</li>`}
function addressCell(peer){
 const addresses=(peer?.TailscaleIPs||[]).filter(ip=>typeof ip==='string'&&ip);
 const ipv4=addresses.find(ip=>!ip.includes(':')),ipv6=addresses.find(ip=>ip.includes(':'));
 const row=(ip,secondary=false)=>`<span class="address-line${secondary?' secondary':''}"><span>${E(ip)}</span><button type="button" class="copy-address" data-copy-address="${E(ip)}" aria-label="${uiText("Скопировать IP-адрес")} ${E(ip)}" title="${uiText("Скопировать IP-адрес")}">${icon('copy')}</button></span>`;
 return ipv4||ipv6?`<span class="address-stack">${ipv4?row(ipv4):''}${ipv6?row(ipv6,Boolean(ipv4)):''}</span>`:'—'
}

function copySelection(text,node){
 const selection=window.getSelection();
 if(!node||node.textContent!==text||!selection)throw Error('Clipboard unavailable');
 const range=document.createRange();range.selectNodeContents(node);selection.removeAllRanges();selection.addRange(range);
 if(!document.execCommand('copy'))throw Error('Clipboard unavailable')
}
async function copyAddress(text,button){
 try{
  if(window.isSecureContext&&navigator.clipboard?.writeText){button.disabled=true;try{await navigator.clipboard.writeText(text)}catch{button.disabled=false;copySelection(text,button.previousElementSibling)}}
  else copySelection(text,button.previousElementSibling);
  toast(uiText("IP-адрес скопирован"))
 }catch{toast(uiText("Не удалось скопировать. Выделите IP-адрес и нажмите Ctrl+C."),true)}
 finally{button.disabled=false}
}

function peerTable(peers,short=false){return `<div class="table-wrap device-table-region"><table class="table peer-table" role="table"><thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">${uiText("Клиент")}</th><th role="columnheader" scope="col">${uiText("Адрес Tailscale")}</th><th role="columnheader" scope="col">${uiText("Состояние")}</th>${short?'':`<th role="columnheader" scope="col">${uiText("Соединение")}</th><th role="columnheader" scope="col">${uiText("Трафик")}</th>`}<th role="columnheader" scope="col">${uiText("Управление")}</th></tr></thead><tbody role="rowgroup">${peers.map(n=>{const card=data.devices?.[n.ID]||{},url=deviceURL(n,card);const isPanel=n.is_self&&!card.custom_url,linkLabel=isPanel?uiText("Панель"):uiText("Веб");return `<tr role="row"><td role="cell" class="peer-identity"><span class="peer-name">${E(n.HostName||n.DNSName||uiText("Устройство"))}<small>${n.is_self?uiText("Этот роутер"):E(n.OS||'—')}${n.ExitNodeOption?' · Exit node':''}</small></span>${card.notes?`<span class="peer-note">${E(card.notes.slice(0,85))}${card.notes.length>85?'…':''}</span>`:''}</td><td role="cell" class="ip">${addressCell(n)}</td><td role="cell" class="peer-state">${goodBadge(n.Online)}</td>${short?'':`<td role="cell" class="peer-connection"><span class="compact-label" aria-hidden="true">${uiText("Соединение")}</span>${n.is_self?uiText("Локально"):panelMonitor.pathLabel(n)}</td><td role="cell" class="peer-traffic"><span class="compact-label" aria-hidden="true">${uiText("Трафик")}</span><span aria-label="${uiText("Получено")} ${bytes(n.RxBytes)}"><span class="traffic-direction" aria-hidden="true">↓</span>${bytes(n.RxBytes)}</span><span aria-label="${uiText("Отправлено")} ${bytes(n.TxBytes)}"><span class="traffic-direction" aria-hidden="true">↑</span>${bytes(n.TxBytes)}</span></td>`}<td role="cell" class="peer-controls"><div class="peer-actions">${url?`<a class="button" href="${E(url)}" target="_blank" rel="noopener noreferrer" aria-label="${linkLabel} — ${E(n.HostName||uiText("Устройство"))}" title="${isPanel?uiText("Панель этого роутера"):uiText("Требуется доступ к устройству; доступность порта не проверена")}">${icon('external')} ${linkLabel}</a>`:''}<button class="text-link" data-device="${E(n.ID)}" aria-label="${uiText("Карточка")} ${E(n.HostName||uiText("устройства"))}">${icon('edit')}</button>${n.is_self?'':`<button class="text-link" data-ping="${E(address(n))}" aria-label="${uiText("Проверить")} ${E(n.HostName||uiText("устройство"))}">${icon('pulse')}</button>`}</div></td></tr>`}).join('')}</tbody></table>${peers.length?'':`<div class="empty">${uiText("В этой сети пока нет доступных клиентов.")}</div>`}</div>`}
function authLink(){const url=data.tailscale.auth_url;if(!url||!/^https:\/\//.test(url))return '';return `<div class="note warn">${uiText("Подтвердите вход в браузере:")} <a href="${E(url)}" target="_blank" rel="noopener noreferrer">${uiText("Открыть страницу регистрации")}</a></div>`}
function overview(){const s=data.tailscale,p=s.prefs,exit=selectedExit(),own=s.self;return intro(uiText("Системный монитор"),uiText("Tailscale на роутере: устройства, защищённые маршруты и выход в интернет."),`<button data-action="${s.backend_state==='Running'?'disconnect':'resume'}">${s.backend_state==='Running'?uiText("Отключить"):uiText("Подключить")}</button><button data-action="restart" class="quiet">${uiText("Перезапустить")}</button>`,
 `<button type="button" id="refresh" class="icon-button" aria-label="${uiText("Обновить данные")}" title="${uiText("Обновить данные")}">${icon('refresh')}</button>`)+health()+authLink()+policyHook.notice()+`<div id="update-notices" aria-live="polite">${updateNoticeRows()}</div>${panelMonitor.summary()}<div class="split"><section class="surface"><div class="network-head"><div class="identity">${E(own.HostName||p.Hostname||uiText("Роутер"))}<small>${E(own.DNSName||uiText("Узел Keenetic / Netcraze"))}</small></div><span id="overview-state" class="status-badge ${s.backend_state==='Running'&&s.online?'good':'warn'}">${E(connectionLabel(s))}</span></div><div class="network-path"><div class="path-node"><strong>${uiText("Ваш роутер")}</strong><small>${E(address(own))}</small></div><span class="path-connector">⟷</span><div class="path-node"><strong>${exit?E(exit.HostName):uiText("Сеть Tailscale")}</strong><small>${exit?uiText("Выход через Exit node"):(s.peers.filter(n=>n.Online).length+` ${uiText("устройств в сети")}`)}</small></div><span class="path-connector">⟷</span><div class="path-node"><strong>${exit?uiText("Интернет"):uiText("Другие устройства")}</strong><small>${exit?uiText("Защищённый выход"):uiText("Прямые связи / DERP")}</small></div></div>${trafficView()}${pairs([[uiText("Сервер управления"),E(p.ControlURL||'—')],[uiText("Выходной узел"),exit?`<a href="#exit">${E(exit.HostName)}</a>`:`<a href="#exit">${uiText("Не используется")}</a>`],[uiText("Адрес IPv6"),E((own.TailscaleIPs||[]).find(x=>x.includes(':'))||'—')],[uiText("Версия клиента"),E(data.client_channel==='awg'?'Tailscale-AWG '+(data.client_release||uiText("Не проверен")):s.version.split('-')[0]||uiText("Не установлен"))]])}<div class="stat-row"><div><strong>${s.peers.filter(n=>n.Online).length}<span> / ${s.peers.length}</span></strong><span>${uiText("Устройств в сети")}</span></div><div><strong>${bytes(data.metrics?.rx_bytes)}</strong><span>${uiText("Получено")}</span></div><div><strong>${bytes(data.metrics?.tx_bytes)}</strong><span>${uiText("Отправлено")}</span></div></div></section><div class="stack"><section class="surface"><h2>${uiText("Состояние роутера")}</h2>${pairs([[uiText("Работает"),E(duration(data.system.uptime))],[uiText("Интерфейс"),E(data.config.tun)],[uiText("Архитектура"),E(data.system.architecture)],[uiText("Подсети"),E((p.AdvertiseRoutes||[]).filter(x=>!x.endsWith('/0')).length)],[uiText("Выход через роутер"),s.exit_advertised?uiText("Объявлен в сети"):uiText("Выключен")]])}<p class="muted small">${uiText("Одобрение маршрутов и Exit node задаётся на сервере вашей сети.")}</p><a href="#native">${uiText("Подключение в Keenetic")}</a></section><section class="surface"><h2>${uiText("Последние операции")}</h2><ul class="job-list">${jobRows()}</ul></section></div></div><section class="surface"><div class="section-heading"><h2>${uiText("Клиенты в сети")}</h2><a href="#peers">${uiText("Все клиенты")}</a></div>${peerTable(s.peers.filter(n=>n.Online).slice(0,5),true)}</section>`}
// Read native Keenetic assignments only while the user is viewing the list.
// The revision and MAC both come from that same read, never from row text.
const deviceEgress=(()=>{
 let generation=0,job=null;
 const segment=()=>uiText("По политике сегмента");
 function bind(){
  const heading=$('.page-exit .page-intro');
  heading.insertAdjacentHTML('beforeend',`<div class="actions"><button type="button" id="device-egress-toggle" aria-expanded="false" aria-controls="device-egress">${uiText("Выход для устройств")}</button></div>`);
  heading.insertAdjacentHTML('afterend',`<section class="surface" id="device-egress" aria-labelledby="device-egress-heading" hidden>
   <div class="router-toolbar">
    <h2 id="device-egress-heading">${uiText("Зарегистрированные клиенты")}</h2>
    <input type="search" class="search" id="device-egress-search" aria-label="${uiText("Имя, IP или MAC")}" placeholder="${uiText("Имя, IP или MAC")}">
    <button type="button" id="device-egress-refresh" class="icon-button" aria-label="${uiText("Обновить")}" title="${uiText("Обновить")}">${icon('refresh')}</button>
   </div>
   <p>${uiText("Устройства с политикой Tailscale используют общий Exit Node роутера. При переходе на резервный узел они переключатся вместе.")}</p>
   <div id="device-egress-info" role="status"></div>
   <div id="device-egress-error" class="error" role="alert"></div>
   <ul id="device-egress-list" aria-labelledby="device-egress-heading"></ul>
  </section>`);
  const root=$('#device-egress'),toggle=$('#device-egress-toggle');
  toggle.onclick=()=>{
   if(root.hidden&&!$('#site-routes').hidden){
    $('#site-routes-toggle').click();
    if(!$('#site-routes').hidden)return;
   }
   root.hidden=!root.hidden;
   toggle.setAttribute('aria-expanded',String(!root.hidden));
   load();
  };
  $('#device-egress-refresh').onclick=load;
 }
 function hints(state){
  const exits=state.policies.filter(p=>p.exit),lines=[];
  if(state.unsaved)lines.push(uiText("В Keenetic есть несохранённые изменения. Сохраните или отмените их и обновите список."));
  if(!exits.length)lines.push(uiText("В разделе «Приоритеты подключений» Keenetic создайте отдельную политику и разрешите в ней только подключение Tailscale")+(state.tun?' ('+state.tun+')':'')+'.');
  if(!state.exit_selected)lines.push(uiText("Сначала выберите внешний Exit Node на этой странице."));
  else if(!exits.some(p=>p.ready))lines.push(uiText("Проверьте, что выходной узел в сети, включён «Доступ к своей LAN» и работает маршрут IPv4 через Tailscale."));
  if(!state.clients.length)lines.push(uiText("Зарегистрируйте устройства в списке клиентов Keenetic."));
  return lines.join(' ');
 }
 function draw(state,list,search){
  const term=search.value.trim().toLowerCase(),mac=term.replace(/[-:.]/g,'');
  const clients=state.clients.filter(c=>[c.name,c.ip,c.mac].some(v=>v?.toLowerCase().includes(term))||
   (mac&&c.mac.toLowerCase().replace(/[-:.]/g,'').includes(mac)));
  const policies=new Map(state.policies.map(p=>[p.id,p]));
  const exits=state.policies.filter(p=>p.exit&&p.ready&&state.exit_selected);
  const others=state.policies.filter(p=>!p.exit&&p.ready);
  function options(c){
   if(state.unsaved||(c.policy_id&&!policies.has(c.policy_id)))return [];
   const targets=c.blocked?[]:exits.filter(p=>p.id!==c.policy_id);
   if(policies.get(c.policy_id)?.exit)return [...targets,{id:'',name:segment()},...others];
   return targets;
  }
  list.innerHTML=clients.map((c,i)=>{
   const current=policies.get(c.policy_id);
   const name=current?.name||c.policy_id||segment();
   return `<li>
    <div><bdi id="device-name-${i}">${E(c.name||c.ip||c.mac)}</bdi>
     <small>${E(c.ip||uiText("IPv4 неизвестен"))} · ${E(c.mac)}</small>
     <small>${goodBadge(c.online)}${c.segment?' · '+E(c.segment):''}</small>
    </div>
    <div><small>${uiText("Политика")}</small><bdi>${E(name)}</bdi>${current?.exit?' <span class="pill">Exit Node</span>':''}
     ${c.blocked?`<small class="exit-warning">${uiText("В разделе «Доступ устройств» запрещён доступ к Tailscale.")}</small>`:''}
    </div>
    ${options(c).length?`<button type="button" data-egress-client="${i}" aria-expanded="false" aria-describedby="device-name-${i}">${uiText("Изменить политику")}</button>`:''}
   </li>`;
  }).join('')||(!state.clients.length?'':`<li role="status">${uiText("Нет подходящих устройств.")}</li>`);
  list.onclick=event=>{
   const button=event.target.closest('[data-egress-client]');
   if(!button)return;
   const expanded=button.getAttribute('aria-expanded')==='true';
   $('#device-egress-form',list)?.remove();
   $('[aria-expanded=true]',list)?.setAttribute('aria-expanded','false');
   if(expanded)return;
   const c=clients[button.dataset.egressClient];
   button.setAttribute('aria-expanded','true');
   button.insertAdjacentHTML('afterend',`<form id="device-egress-form">
    <p id="device-egress-warning" class="muted small">${uiText("Политика заменит прежнюю. Без рабочего Exit Node устройство может остаться без интернета. После смены проверьте внешний IP на самом устройстве.")}</p>
    <label>${uiText("Политика устройства")}<select name="policy_id" aria-describedby="device-egress-warning">
     <option disabled selected>${uiText("Выберите политику")}</option>
     ${options(c).map(p=>`<option value="${E(p.id)}">${p.exit?'Exit Node · ':''}${E(p.name||p.id)}</option>`).join('')}
    </select></label>
    <button type="submit" class="primary" disabled>${uiText("Проверить и применить")}</button>
    <button type="button" class="text-link">${uiText("Отмена")}</button>
   </form>`);
   const form=$('#device-egress-form',list),select=form.elements.policy_id,submit=$('[type=submit]',form);
   decorateFields(form);
   select.focus();
   select.onchange=()=>{submit.disabled=select.selectedIndex<1};
   $('.text-link',form).onclick=()=>{button.click();button.focus()};
   form.onsubmit=event=>{
    event.preventDefault();
    if(submit.disabled||select.selectedIndex<1)return;
    const editor={client:c,snapshot:()=>form.isConnected?select.value:null};
    return plan('device_egress',{mac:c.mac,policy_id:select.value,revision:state.revision},undefined,editor);
   };
  };
 }
 async function load(){
  const root=$('#device-egress'),request=++generation,owner=session;
  if(!root)return;
  const list=$('#device-egress-list'),info=$('#device-egress-info'),error=$('#device-egress-error');
  const search=$('#device-egress-search'),refresh=$('#device-egress-refresh');
  const current=()=>root.isConnected&&request===generation&&owner===session&&session.authenticated;
  list.replaceChildren();
  list.onclick=search.oninput=null;
  info.className='muted';
  info.textContent=job?uiText("Выполняется"):uiText("Загрузка…");
  error.textContent='';
  refresh.disabled=search.disabled=true;
  if(root.hidden||job)return;
  list.setAttribute('aria-busy','true');
  try{
   const state=await api('/api/device-egress');
   if(!current())return;
   if(!Array.isArray(state?.clients)||!Array.isArray(state.policies)||!state.revision||
    typeof state.unsaved!=='boolean'||typeof state.exit_selected!=='boolean'||
    state.clients.some(c=>!c?.mac||typeof c.policy_id!=='string'||typeof c.blocked!=='boolean')||
    state.policies.some(p=>!p?.id||typeof p.ready!=='boolean'||typeof p.exit!=='boolean')){
    throw Error(uiText("Роутер вернул неполный ответ. Проверьте соединение."));
   }
   info.textContent=hints(state);
   if(info.textContent)info.className='note warn';
   draw(state,list,search);
   search.disabled=!state.clients.length;
   search.oninput=()=>draw(state,list,search);
  }catch(e){
   if(!current())return;
   info.textContent='';
   error.textContent=e.status===404?uiText("Управление выходом для устройств недоступно в этой версии панели."):e.message;
  }finally{
   if(current()){list.setAttribute('aria-busy','false');refresh.disabled=false}
  }
 }
 function review(client,target){
  const row=$('#confirm-changes .change-row');
  if(!row)return;
  $('strong',row).textContent=[client.name,client.ip,client.mac].filter(Boolean).join(' · ');
  if(!client.policy_id)$('.before',row).textContent=segment();
  if(!target)$('.after',row).textContent='→ '+segment();
 }
 return {bind,load,review,pending:j=>job===j,start(j){job=j;void load()},finish(){job=null;void load()},reset(){job=null;generation++}};
})();

// Outbound DNS routes on Keenetic and the connector role point in opposite
// directions. Read only the open tab. Bind every change to its own revision.
const siteRoutes=(()=>{
 let generation=0,job=null;
 const malformed=()=>Error(uiText("Роутер вернул неполный ответ. Проверьте соединение."));
 const bools=(o,keys)=>keys.every(k=>typeof o[k]==='boolean');
 const count=x=>Number.isSafeInteger(x)&&x>=0;
 function validate(s,connector){
  if(typeof s?.revision!=='string'||!/^[a-f0-9]{64}$/.test(s.revision))throw malformed();
  if(connector){
   if(!bools(s,['enabled','available','cloud','tagged','online','forwarding','can_enable','can_disable','routes_known','truncated'])||
      !Array.isArray(s.domains)||s.domains.some(d=>typeof d?.name!=='string'||!d.name||!count(d.routes)))throw malformed();
  }else if(!bools(s,['supported','exit_selected','ready','unsaved','stats_known'])||typeof s.tun!=='string'||!count(s.other_groups)||
     !Array.isArray(s.rules)||s.rules.some(r=>typeof r?.domain!=='string'||!r.domain||typeof r.editable!=='boolean'||
       (r.paused!==undefined&&typeof r.paused!=='boolean')||!count(r.ipv4)||!count(r.ipv6)))throw malformed();
 }
 function matches(action,params,editor,preview){
  const c=preview?.changes?.[0];
  if(!preview?.id||!Array.isArray(preview.changes)||preview.changes.length!==1||!c)return false;
  if(action==='app_connector')return c.name==='App Connector'&&c.before===!params.enabled&&c.after===params.enabled;
  const before=params.operation==='add'?'—':editor.paused(params.domain)?'Выкл.':editor.tun;
  const after=params.operation==='remove'?'—':params.operation==='pause'?'Выкл.':editor.tun;
  return c.name===params.domain&&c.before===before&&c.after===after;
 }
 function bind(){
  $('#device-egress-toggle').insertAdjacentHTML('afterend',`<button type="button" id="site-routes-toggle" aria-expanded="false" aria-controls="site-routes">${uiText("Маршруты сайтов")}</button>`);
  $('#device-egress').insertAdjacentHTML('afterend',`<section class="surface" id="site-routes" aria-labelledby="site-routes-toggle" hidden>
   <div class="serve-tabs" role="group" aria-label="${uiText("Маршруты сайтов")}">
    <button type="button" aria-pressed="true" data-site-view="router">${uiText("Через Exit Node")}</button>
    <button type="button" aria-pressed="false" data-site-view="connector">App Connector</button>
    <button type="button" id="site-refresh" class="icon-button" aria-label="${uiText("Обновить")}" title="${uiText("Обновить")}">${icon('refresh')}</button>
   </div>
   <div id="site-status" role="status"></div>
   <div id="site-error" class="error" role="alert"></div>
   <div id="site-content"></div>
  </section>`);
  const root=$('#site-routes'),toggle=$('#site-routes-toggle');
  const discard=()=>!settingsEditors.get('site-form')?.changed()||window.confirm(uiText("Обновить данные и сбросить несохранённые изменения?"));
  toggle.onclick=()=>{
   if(!discard())return;
   root.hidden=!root.hidden;
   toggle.setAttribute('aria-expanded',String(!root.hidden));
   if(!root.hidden&&!$('#device-egress').hidden)$('#device-egress-toggle').click();
   void load();
  };
  for(const button of $$('[data-site-view]',root))button.onclick=()=>{
   if(button.getAttribute('aria-pressed')==='true'||!discard())return;
   for(const tab of $$('[data-site-view]',root))tab.setAttribute('aria-pressed',String(tab===button));
   void load();
  };
  $('#site-refresh').onclick=()=>{if(discard())void load()};
 }
 function drawNative(container,s){
  const writable=s.supported&&!s.unsaved;
  const canRoute=writable&&s.ready&&s.exit_selected&&!!s.tun;
  const canAdd=canRoute&&s.rules.length<32;
  const hint=!s.supported?uiText("Не удалось подтвердить поддержку маршрутов DNS на этом роутере."):
   s.unsaved?uiText("В Keenetic есть несохранённые изменения. Сохраните или отмените их и обновите список."):
   !s.exit_selected?uiText("Сначала выберите внешний Exit Node на этой странице."):
   !s.ready||!s.tun?uiText("Проверьте доступность выбранного выхода, подключение Tailscale и настройку «Доступ к своей LAN»."):
   !canAdd?uiText("Добавлено максимально допустимое число доменов."):'';
  container.innerHTML=`<div class="section-heading"><h2>${uiText("Сайты через Exit Node")}</h2>
   ${s.supported?`<span class="pill">${s.rules.length} / 32</span>`:''}</div>
   <p>${uiText("Роутер направляет трафик к этим сайтам через выбранный Exit Node. Правила действуют для устройств с политикой по умолчанию, которые используют DNS роутера.")}</p>
   ${hint?`<div class="note warn">${hint}</div>`:''}
   ${canAdd?`<form id="site-form">
    <label>${uiText("Домен сайта")}<input name="domain" placeholder="example.org" inputmode="url" autocomplete="off" autocapitalize="off" spellcheck="false" required aria-describedby="site-hint site-invalid"></label>
    <button type="submit" class="primary" disabled>${uiText("Добавить")}</button>
   </form><div id="site-invalid" class="error" role="alert"></div>`:''}
   <p class="muted small" id="site-hint">${uiText("Укажите домен без маски. Правило охватывает все поддомены и может затронуть другие сайты с тем же IP. Если выход недоступен, сайт может не открыться.")}</p>
   ${s.rules.length?`<ul class="site-list">${s.rules.map((r,i)=>`<li>
    <bdi>${E(r.domain)}</bdi>
    ${r.paused?`<span class="status-badge">${uiText("На паузе")}</span>`:s.stats_known?`<small>IPv4 · ${r.ipv4} &nbsp; IPv6 · ${r.ipv6}</small>`:''}
    ${writable&&r.editable?`<div class="actions">
     ${!r.paused||canRoute?`<button type="button" data-toggle-site="${i}" aria-label="${r.paused?uiText("Возобновить"):uiText("Приостановить")} ${E(r.domain)}">${r.paused?uiText("Возобновить"):uiText("Приостановить")}</button>`:''}
     <button type="button" data-remove-site="${i}" aria-label="${uiText("Удалить правило")} ${E(r.domain)}">${uiText("Удалить")}</button>
    </div>`:`<small>${uiText("Только просмотр")}</small>`}
   </li>`).join('')}</ul>`:''}
   ${s.stats_known&&s.rules.some(r=>!r.paused)?`<p class="muted small">${uiText("Счётчики показывают адреса, обнаруженные через DNS. Проверьте доступ к сайту с устройства.")}</p>`:''}
   ${s.other_groups?`<p class="muted small">${uiText("Других групп доменов на роутере")} · ${s.other_groups}. ${uiText("Панель не меняет эти группы.")}</p>`:''}`;
  const form=$('#site-form',container);
  const input=form?.elements.domain;
  const request=generation;
  const editor={tun:s.tun,paused:domain=>s.rules.find(r=>r.domain===domain)?.paused,
   snapshot:()=>container.isConnected&&generation===request?input?.value||'':null,
   changed:()=>!!input?.isConnected&&!!input.value};
  const review=(operation,domain)=>plan('site_route',{operation,domain,revision:s.revision},undefined,editor);
  for(const btn of $$('[data-remove-site]',container))btn.onclick=()=>review('remove',s.rules[btn.dataset.removeSite].domain);
  for(const btn of $$('[data-toggle-site]',container))btn.onclick=()=>{
   const rule=s.rules[btn.dataset.toggleSite];
   return review(rule.paused?'resume':'pause',rule.domain);
  };
  if(!form)return;
  settingsEditors.set(form.id,editor);
  decorateFields(form);
  const submit=$('[type=submit]',form),invalid=$('#site-invalid');
  editor.reject=message=>{
   input.setAttribute('aria-invalid','true');
   invalid.textContent=message;
   input.focus();
  };
  input.oninput=()=>{
   submit.disabled=!input.value.trim();
   invalid.textContent='';
   input.removeAttribute('aria-invalid');
   for(const b of $$('[data-remove-site],[data-toggle-site]',container))b.disabled=!!input.value.trim();
  };
  form.onsubmit=event=>{
   event.preventDefault();
   const typed=input.value.trim(),domain=typed.toLowerCase().replace(/\.$/,'');
   const parts=domain.split('.');
   if(/[^A-Za-z0-9.-]/.test(typed)||domain.length>253||parts.length<2||parts.some(part=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))||/^\d+$/.test(parts.at(-1))){
    return editor.reject(uiText("Введите домен латиницей или в Punycode, без адреса страницы, порта и звёздочки."));
   }
   if(s.rules.some(r=>r.domain===domain))return editor.reject(uiText("Такой домен уже добавлен."));
   return review('add',domain);
  };
 }
 function drawConnector(container,s){
  const hints=[];
  if(!s.available)hints.push(uiText("Запустите клиент Tailscale и проверьте поддержку App Connector в его версии."));
  else if(!s.cloud)hints.push(uiText("Поддержка App Connector на этом сервере управления не подтверждена. Включение недоступно."));
  else{
   if(!s.online)hints.push(uiText("Подключите роутер к сети Tailscale."));
   if(!s.tagged)hints.push(uiText("Назначьте роутеру тег коннектора в Tailscale. Смена тега может повлиять на права доступа."));
   if(!s.forwarding)hints.push(uiText("Проверьте пересылку IP-пакетов на роутере."));
  }
  const enabled=s.enabled,canChange=enabled?s.can_disable:s.available&&s.cloud&&s.online&&s.tagged&&s.forwarding&&s.can_enable;
  if(!canChange&&!hints.length)hints.push(uiText("Невозможно изменить роль App Connector. Проверьте требования и обновите список."));
  container.innerHTML=`<div class="section-heading"><h2>${uiText("Через этот роутер")}</h2>
    <span class="status-badge ${enabled?'good':''}">${enabled?uiText("Включено"):s.available?uiText("Выключено"):uiText("Нет данных")}</span></div>
   <p>${uiText("Другие устройства Tailscale смогут открывать выбранные сайты через этот роутер. Домены и разрешения задаются в консоли Tailscale.")}</p>
   ${hints.length?`<div class="note warn">${hints.join(' ')}</div>`:''}
   <div class="site-actions">
    ${canChange?`<button id="site-role" type="button">${enabled?uiText("Выключить App Connector"):uiText("Включить App Connector")}</button>`:''}
    <a target="_blank" rel="noopener noreferrer" href="https://tailscale.com/docs/features/app-connectors/how-to/setup">${uiText("Как настроить App Connector")}</a>
   </div>
   ${enabled?`<h3>${uiText("Домены коннектора")}</h3>
    ${s.routes_known&&s.domains.length?`<ul class="site-list">${s.domains.map(d=>`<li><bdi>${E(d.name)}</bdi><small>${uiText("Адресов")} · ${d.routes}</small></li>`).join('')}</ul>
    ${s.truncated?`<p>${uiText("Показана только часть списка.")}</p>`:''}
    <p class="muted small">${uiText("Обнаруженные адреса ещё не подтверждают одобрение маршрутов. Проверьте его на сервере и откройте сайт с другого устройства.")}</p>`:
    `<p class="muted">${s.routes_known&&!s.truncated?uiText("Коннектор пока не обнаружил домены."):uiText("Нет данных об обнаруженных доменах.")}</p>`}`:''}`;
  const control=$('#site-role',container);
  if(control)control.onclick=()=>plan('app_connector',{enabled:!enabled,revision:s.revision},undefined,{snapshot:()=>control.isConnected?s.revision:null});
 }
 async function load(){
  const root=$('#site-routes'),request=++generation,owner=session;
  if(!root)return;
  settingsEditors.delete('site-form');
  const status=$('#site-status'),error=$('#site-error'),container=$('#site-content'),refresh=$('#site-refresh');
  const current=()=>root.isConnected&&generation===request&&owner===session&&session.authenticated;
  const connector=$('[data-site-view="connector"]',root).getAttribute('aria-pressed')==='true';
  error.textContent='';
  container.replaceChildren();
  refresh.disabled=true;
  status.textContent=job?uiText("Выполняется"):uiText("Загрузка…");
  if(root.hidden||job)return;
  container.setAttribute('aria-busy','true');
  try{
   const state=await api(connector?'/api/app-connector':'/api/site-routes');
   if(!current())return;
   validate(state,connector);
   if(connector)drawConnector(container,state);
   else drawNative(container,state);
  }catch(e){
   if(!current())return;
   error.textContent=e.status===404?uiText("Обновите панель для работы с маршрутами сайтов."):e.message;
  }finally{
   if(current()){
    status.textContent='';
    refresh.disabled=false;
    container.setAttribute('aria-busy','false');
   }
  }
 }
 return {bind,load,matches,pending:j=>job===j,start(j){job=j;void load()},finish(){job=null;void load()},reset(){job=null;generation++}};
})();

function actionEditor(action){
 if(action==='public_routes')return publicRoutes;
 if(action==='device_egress')return deviceEgress;
 if(action==='site_route'||action==='app_connector')return siteRoutes;
}


// The dashboard owns the active exit. Never infer a working path from Online.
const exitFailover=(()=>{
 const title=n=>n.HostName||n.DNSName||address(n);
 const name=id=>id?title(data.tailscale.peers.find(n=>n.ID===id)||{HostName:id}):'—';
 const choices=s=>s.peers.filter(n=>n.ID&&n.ID!==s.self?.ID&&!n.is_self&&n.ExitNodeOption&&!n.Expired);
 const signature=s=>JSON.stringify([s.prefs.ExitNodeID,s.prefs.ExitNodeExpression,s.exit_advertised,s.backend_state,s.online,data.exit_failover?.revision,
  choices(s).map(n=>[n.ID,n.Online,title(n),address(n)])]);
 function view(s){
  const f=data.exit_failover;
  if(!f)return '';
  const id=s.prefs.ExitNodeID;
  const online=choices(s).filter(n=>n.Online===true);
  const fixed=id&&!s.exit_advertised&&!s.prefs.ExitNodeExpression;
  const ready=fixed&&s.online&&s.backend_state==='Running'&&online.some(n=>n.ID===id);
  const candidates=online.filter(n=>n.ID!==id);
  const edit=ready&&(!f.enabled||id===f.primary)&&candidates.length>0;
  const missing=f.enabled&&!candidates.some(n=>n.ID===f.backup);
  const hint=s.exit_advertised?uiText("При выборе внешнего узла роутер перестанет раздавать интернет через Tailscale."):
   !fixed?uiText("Выберите внешний узел ниже, чтобы проверить интернет и настроить резерв."):
   f.enabled&&id===f.backup?uiText("Чтобы вернуться, выберите основной узел вручную. Резервирование отключится."):
   !ready?uiText("Основной узел должен быть доступен."):
   !candidates.length?uiText("Для резерва нужен ещё один выходной узел в сети."):
   uiText("Проверка раз в минуту. После трёх сбоев подряд роутер перейдёт на резерв. Возврат вручную.");
  return `<section id="exit-failover" aria-labelledby="exit-failover-heading">
   <div class="section-heading"><h3 id="exit-failover-heading">${uiText("Резервный выход")}</h3>
    <span id="exit-mode" class="status-badge" role="status"></span></div>
   ${id||f.enabled?`<p class="exit-pair">${uiText("Основной узел")} · <strong>${E(name(f.enabled?f.primary:id))}</strong></p>`:''}
   ${f.enabled&&!edit?`<p class="exit-pair">${uiText("Резервный узел")} · <strong>${E(name(f.backup))}</strong></p>`:''}
   <p class="muted small" id="exit-hint">${hint}</p>
   ${edit?`<form id="exit-backup-form">
    <label>${uiText("Резервный узел")}<select name="backup" required aria-describedby="exit-hint">
     ${!f.enabled?`<option value="">${uiText("Выберите устройство")}</option>`:missing?`<option disabled selected value="">${E(name(f.backup))} · ${uiText("Недоступен")}</option>`:''}
     ${candidates.map(n=>`<option value="${E(n.ID)}" ${f.enabled&&n.ID===f.backup?'selected':''}>${E(title(n))} · ${E(address(n))}</option>`).join('')}
    </select></label>
    <button type="submit" class="primary" disabled>${f.enabled?uiText("Сменить резерв"):uiText("Включить резервирование")}</button>
   </form>`:''}
   ${f.enabled?`<button id="exit-backup-off" type="button" class="text-link">${uiText("Отключить резервирование")}</button>`:''}
   ${fixed?`<div class="exit-health">
    <button id="exit-check" type="button" aria-describedby="exit-scope">${uiText("Проверить интернет")}</button>
    <span class="muted small" id="exit-scope">${uiText("IPv4 с роутера через")} ${E(name(id))}</span>
    <div id="exit-result" role="status" aria-atomic="true"></div>
   </div>`:''}
   <div id="exit-stale" class="note" role="alert" hidden>${uiText("Выход или настройки резерва изменились. Обновите страницу.")}
    <button type="button" class="text-link">${uiText("Обновить данные")}</button></div>
  </section>`;
 }
 function status(f){
  const mode=$('#exit-mode');
  const label={
   off:uiText("Выключено"),primary:uiText("Выбран основной"),backup:uiText("На резерве"),
   paused:uiText("Резервирование приостановлено"),unavailable:uiText("Резерв недоступен"),
   switch_error:uiText("Ошибка переключения"),checking:uiText("Проверяю…"),switching:uiText("Переключение…")
  }[f.state]||uiText("Нет данных");
  if(mode.textContent!==label)mode.textContent=label;
  mode.className='status-badge '+({primary:'good',switch_error:'bad',paused:'warn',unavailable:'warn',backup:'warn'}[f.state]||'');
  const button=$('#exit-check'),out=$('#exit-result');
  if(!button||button.dataset.busy)return;
  button.disabled=['checking','switching'].includes(f.state)||data.tailscale.backend_state!=='Running'||!data.tailscale.online;
  if(!f.checked_at||f.checked_id!==data.tailscale.prefs.ExitNodeID){out.textContent='';return}
  const msg={
   ok:uiText("Интернет доступен"),failed:uiText("Нет ответа от обеих контрольных точек"),
   dns:uiText("Нет ответа DNS"),route:uiText("Маршрут через Tailscale не подтверждён"),
   timeout:uiText("Время проверки истекло"),offline:uiText("Узел не в сети")
  }[f.result]||uiText("Проверка не дала однозначного результата");
  const failures=f.enabled&&f.failures>0?` · ${uiText("Сбоев подряд")} ${f.failures}`:'';
  const text=`${msg}${failures} · ${date(f.checked_at)}`;
  out.className=f.result==='ok'?'exit-ok':'exit-warning';
  if(out.textContent!==text)out.textContent=text;
 }
 function bind(){
  const root=$('#exit-failover');
  if(!root)return;
  const s=data.tailscale,id=s.prefs.ExitNodeID,f=data.exit_failover,revision=f.revision;
  root.dataset.source=signature(s);
  $('#exit-stale button').onclick=()=>refresh(true);
  const form=$('#exit-backup-form'),off=$('#exit-backup-off'),check=$('#exit-check');
  if(form){
   const select=form.elements.backup,submit=$('[type=submit]',form);
   bindSettingsForm(form,['backup'],'exit_failover',({backup})=>({enabled:true,primary:id,backup,revision}));
   form.addEventListener('change',()=>{submit.disabled=!select.value||select.value===f.backup});
   $('.draft-actions button',form).addEventListener('click',()=>{submit.disabled=true});
  }
  if(off)off.onclick=()=>plan('exit_failover',{enabled:false,revision},undefined,form&&settingsEditors.get(form.id));
  if(check)check.onclick=async()=>{
   if(check.disabled||check.dataset.busy)return;
   const out=$('#exit-result');
   check.disabled=true;check.dataset.busy='1';
   out.className='muted';out.textContent=uiText("Проверяю…");
   try{
    const reply=await api('/api/exit-check',{id});
    if(!root.isConnected||!session.authenticated)return;
    if(reply?.checked_id!==id||!reply.checked_at)throw Error(uiText("Проверка не дала однозначного результата"));
    delete check.dataset.busy;
    if(root.dataset.source===signature(data.tailscale)&&$('#exit-stale').hidden){
     const latest=data.exit_failover;
     status(latest.checked_at>reply.checked_at?latest:reply);
    }
   }catch(error){
    if(!root.isConnected||!$('#exit-stale').hidden)return;
    delete check.dataset.busy;
    check.disabled=false;out.className='exit-warning';out.textContent=error.message;
   }
  };
  status(f);
 }
 function tick(){
  const root=$('#exit-failover');
  if(!root||!data.exit_failover)return;
  if(root.dataset.source===signature(data.tailscale)&&$('#exit-stale').hidden){status(data.exit_failover);return}
  if(preparingPlan||pendingPlan||$('dialog[open]'))return;
  if(!hasDrafts()){void render();return}
  // A new selection must never silently become the primary of a pending edit.
  $('#exit-stale').hidden=false;
  $('#exit-mode').textContent=uiText("Нет данных");
  $('#exit-mode').className='status-badge warn';
  const out=$('#exit-result');if(out)out.textContent='';
  for(const el of $$('#exit-backup-form select,#exit-backup-form [type=submit],#exit-backup-off,#exit-check,[data-exit],#exit-options [type=submit]'))el.disabled=true;
 }
 return {choices,view,bind,tick};
})();
function exitView(){const s=data.tailscale,p=s.prefs,selected=p.ExitNodeID||p.ExitNodeIP||p.ExitNodeExpression,nodes=exitFailover.choices(s);return intro(uiText("Выход в интернет"),uiText("Настройка внешнего Exit node и раздачи интернета через этот роутер."))+`<div class="split"><section class="surface"><div class="section-heading"><h2 id="exit-chooser">${uiText("Выход через другое устройство")}</h2><span class="pill">${nodes.length} ${uiText("доступно")}</span></div>${exitFailover.view(s)}<div class="node-choice ${!selected?'selected':''}"><div><h3>${uiText("Прямое подключение")}</h3><p>${uiText("Не использовать другой Exit node")}</p></div><button data-exit="" ${!selected?'disabled':''}>${!selected?uiText("Выбрано"):uiText("Выбрать")}</button></div>${nodes.map(n=>`<div class="node-choice ${n.ID===p.ExitNodeID?'selected':''}"><div><h3>${E(n.HostName)} ${n.ID===p.ExitNodeID?`<span class="pill">${uiText("Текущий")}</span>`:''}</h3><p>${goodBadge(n.Online)} · ${E(address(n))} · ${E(n.OS||uiText("Устройство"))}</p></div><button data-exit="${E(n.ID)}" ${!n.Online||n.ID===p.ExitNodeID?'disabled':''}>${n.ID===p.ExitNodeID?uiText("Выбран"):uiText("Выбрать")}</button></div>`).join('')}${nodes.length?'':`<p class="empty">${uiText("В сети пока нет одобренных Exit nodes. Сначала включите эту роль на одном из устройств и разрешите её в консоли сервера.")}</p>`}<form id="exit-options">${check('allow_lan',uiText("Доступ к своей LAN"),uiText("Исключение для локальной сети при использовании внешнего Exit node. Не управляет объявлением подсетей."),p.ExitNodeAllowLANAccess)}<div class="form-actions"><button type="submit" ${!selected?'disabled':''}>${uiText("Сохранить доступ к LAN")}</button></div></form></section><section class="surface"><h2>${uiText("Этот роутер — Exit node")}</h2><p class="muted">${uiText("Другие устройства смогут использовать интернет-подключение вашего роутера.")}</p><form id="advertise-form">${check('advertise_exit',uiText("Раздавать интернет в Tailscale"),uiText("Объявить этот роутер как выходной узел."),s.exit_advertised)}<div class="note">${uiText("После включения разрешите маршруты")} <code>0.0.0.0/0</code> ${uiText("и")} <code>::/0</code> ${uiText("в консоли Tailscale / Headscale.")}</div><div class="form-actions"><button type="submit" class="primary">${uiText("Проверить и применить")}</button></div></form><div id="egress-section" class="egress-control"><h3>${uiText("Через что раздавать интернет")}</h3><p class="muted">${uiText("Получение политик подключений…")}</p></div><div class="keyline"></div><h3>${uiText("Проверка выхода")}</h3><p class="muted small">${uiText("HTTPS-запрос через интерфейс Tailscale без изменения настроек.")}</p><button data-diag="exit">${uiText("Проверить выход")}</button></section></div>`}
function peersView(){
 if(wakePanel.active())return wakePanel.view();
 const all=[{...data.tailscale.self,Online:data.tailscale.online,is_self:true},...data.tailscale.peers];const peers=all.filter(n=>[n.HostName,n.DNSName,...(n.TailscaleIPs||[]),data.devices?.[n.ID]?.notes].join(' ').toLowerCase().includes(query.toLowerCase()));return intro(uiText("Клиенты"),uiText("Клиенты сети Tailscale, их веб-интерфейсы и ваши личные заметки."))+wakePanel.tabs()+`<section class="surface"><div class="section-heading"><h2>${uiText("Узлы сети")} <span class="pill">${all.length}</span></h2><input id="peer-search" class="search" type="search" aria-label="${uiText("Найти клиента")}" placeholder="${uiText("Имя, IP или заметка")}" value="${E(query)}"></div>${peerTable(peers)}<p class="device-help">${uiText("«Панель» открывает управление этим роутером. «Веб» — адрес другого узла, обычно Tailscale :5252. Это ссылка, а не подтверждение доступности: нужен включённый веб-клиент и доступ через Tailscale. На Headscale 0.29.7 встроенный веб-клиент работает для просмотра сведений. Другой адрес и заметку можно задать в карточке.")}</p></section>`}
// Public IPv4 advertisements are independent of default routes. A manually
// entered prefix must never take ownership of an address maintained by DNS.
const publicRoutes=(()=>{
 let generation=0,job=null;
 const imports=new WeakMap(),selections=new WeakMap();
 const malformed=()=>Error(uiText("Роутер вернул неполный ответ. Проверьте соединение."));
 const items=(values,max)=>Array.isArray(values)&&values.length<=max&&values.every(x=>typeof x==='string'&&x.length>0&&x.length<=253);
 function supported(){
  const match=/^v?(\d+)\.(\d+)\./.exec(data.panel_version||session.version||'');
  return !match||Number(match[1])>1||Number(match[1])===1&&Number(match[2])>=17;
 }
 let receiveOpen=false;
 function domainBox(){
  return '<section id="domain-sites" class="surface" aria-live="polite"></section>';
 }
 let siteRun=0;
 async function domainView(){
  const el=$('#domain-sites');
  if(!el)return;
  const run=++siteRun, mode=receiveOpen?'use':'share', t=uiText;
  const title=t("Сервисы по доменам");
  const head='<div class="section-heading"><h2>'+title+'</h2><button class="icon-button" type="button" aria-label="'+t("Обновить")+'" id="sites-refresh">'+icon('refresh')+'</button></div>';
  el.innerHTML=head+'<p class="muted small">'+t("Загрузка…")+'</p>';
  const names=['YouTube','Instagram','ChatGPT'];
  try{
   const state=await api('/api/xkeen-sites');
   if(!el.isConnected||run!==siteRun)return;
   if(!Array.isArray(state.peers)||!state.revision)throw malformed();
   let html=head;
   const peer=state.peers.find(p=>p.id===state.peer);
   const name=p=>[p?.name,p?.ip].filter(Boolean).join(' · ');
   let clients=[];
   if(state.enabled){
    const ready=state.active&&state.approved;
    const label=ready?t("Включено"):state.active?t("Ожидается одобрение подсети в Headscale"):t("Приостановлено");
    html+='<p><span class="'+(ready?'exit-ok':'exit-warning')+'">'+label+'</span> · '+names.filter((_,i)=>state.mask&(1<<i)).join(', ')+'</p>';
    html+='<p>'+E(state.mode==='share'?t("Получатель"):t("Источник"))+' · <bdi>'+E(name(peer)||state.peer)+'</bdi>'+(peer&&!peer.online?' · '+t("Не в сети"):'')+(state.mode==='use'?' → <bdi>'+E(state.ip)+'</bdi>':'')+'</p>';
    if(state.error)html+='<p class="error">'+E(t(state.error))+'</p>';
    html+='<p class="muted small">'+t("Служебная сеть")+' '+E(state.prefix)+' · DNS '+Number(state.queries||0)+' · TCP '+Number(state.connections||0)+' · '+t("Ошибки")+' '+Number(state.failures||0)+'</p>';
    html+='<div class="actions"><button type="button" class="secondary" id="sites-off">'+t("Отключить сервисы")+'</button></div>';
   }else{
    html+='<p class="muted">'+(mode==='share'?t("Выберите получателя. Роутер направит выбранные домены в локальный SOCKS XKeen. Остальные маршруты останутся прежними."):t("Выберите роутер с XKeen и одного клиента с DNS этого роутера. На источнике разрешите доступ этому роутеру."))+'</p>';
    if(mode==='use'){
     clients=(await api('/api/router-clients')).filter(c=>c.online&&c.registered&&c.ip&&c.mac);
     if(!el.isConnected||run!==siteRun)return;
    }
    const select=(id,label,options)=>'<label class="site-picker"><span>'+label+'</span><select id="'+id+'" required><option value="">'+t("Выберите устройство")+'</option>'+options.map((text,i)=>'<option value="'+i+'">'+E(text)+'</option>').join('')+'</select></label>';
    html+='<form id="site-setup">'+select('sites-peer',mode==='share'?t("Получатель"):t("Источник"),state.peers.map(p=>name(p)+(p.online?'':' · '+t("Не в сети"))));
    if(mode==='use')html+=select('sites-client',t("Клиент роутера"),clients.map(c=>[c.name,c.ip].filter(Boolean).join(' · ')));
    html+='<div class="site-switches">'+names.map((n,i)=>check('site'+i,n,'',true)).join('')+'</div>';
    html+='<p class="muted small">'+t("Нужны ZHeadscale 0.18 или TailscaleKeen 1.21 и системный DNS. Поддерживаются TCP 80 и 443.")+'</p>';
    html+='<div class="actions"><button class="primary" type="submit">'+(mode==='share'?t("Разрешить доступ"):t("Использовать сервисы"))+'</button></div></form>';
   }
   el.innerHTML=html;
   $('#sites-refresh').onclick=domainView;
   const submit=async payload=>{
    const button=$('#sites-off')||$('#site-setup button');
    if(!button||button.disabled)return;
    button.disabled=true;
    try{
     await api('/api/xkeen-sites',{...payload,revision:state.revision,confirm:true});
     toast(payload.mode==='off'?t("Сервисы отключены"):t("Настройки сохранены"));
     await domainView();
    }catch(error){toast(error.message,true)}finally{button.disabled=false}
   };
   if(state.enabled){
    $('#sites-off').onclick=()=>{
     if(confirm(t("Отключить сервисы и удалить связанное правило? Текущие соединения прервутся.")))void submit({mode:'off'});
    };
   }else{
    $('#site-setup').onsubmit=event=>{
     event.preventDefault();
     const remote=state.peers[Number($('#sites-peer').value)];
     const client=mode==='use'?clients[Number($('#sites-client').value)]:null;
     const mask=names.reduce((a,n,i)=>a|($('input[name="site'+i+'"]',el).checked?1<<i:0),0);
     if(!mask){toast(t("Выберите хотя бы один сервис."),true);return}
     if(!remote||mode==='use'&&!client)return;
     const question=mode==='share'?t("Опубликовать служебную сеть 10.253.240.0/20 и разрешить выбранному устройству доступ через XKeen?"):t("Обрабатывать DNS этого клиента на роутере и передавать выбранные соединения источнику?");
     if(!confirm([question,name(remote),client?.ip,names.filter((_,i)=>mask&(1<<i)).join(', ')].filter(Boolean).join('\n')))return;
     void submit({mode,peer:remote.id,peer_ip:remote.ip,mask,ip:client?.ip,mac:client?.mac});
    };
   }
  }catch(error){
   if(run!==siteRun||!el.isConnected)return;
   el.innerHTML=head+'<p class="error">'+E(error.message)+'</p>';
   $('#sites-refresh').onclick=domainView;
  }
 }

 function xkeenView(){
  const directions=supported()?`<div class="serve-tabs xkeen-tabs" role="group" aria-label="${uiText("Направление маршрутов")}">
    <button type="button" id="xkeen-to-share" aria-controls="public-routes" aria-pressed="${!receiveOpen}">
     ${uiText("Раздавать через этот роутер")}<small id="xkeen-share-state">${uiText("Загрузка…")}</small>
    </button>
    <button type="button" id="xkeen-to-receive" aria-controls="xkeen-incoming" aria-pressed="${receiveOpen}">
     ${uiText("Использовать на этом роутере")}<small id="xkeen-accept-state"></small>
    </button>
   </div>`:'';
  return intro('XKeen',uiText("Через Tailscale идут только выбранные адреса. Включать Exit Node не нужно."))+directions+(data.xkeen_sites===true?domainBox():'')+view(true);
 }
 function showDirection(receive){
  if(!$('#xkeen-to-share'))return;
  receiveOpen=receive;
  $('#xkeen-to-share').setAttribute('aria-pressed',String(!receive));
  $('#xkeen-to-receive').setAttribute('aria-pressed',String(receive));
  $('#public-routes').hidden=receive;
  $('#xkeen-incoming').hidden=!receive;
  if($('#domain-sites'))void domainView();
 }
 function routeCount(n){
  const form=new Intl.PluralRules(panelLanguage).select(n);
  return n+' '+(form==='one'?uiText("маршрут"):form==='few'?uiText("маршрута"):uiText("маршрутов"));
 }
 function shareStatus(state){
  const status=$('#xkeen-share-state');
  if(!status)return;
  const active=state.enabled||state.xkeen;
  const problem=state.pending||state.drift||state.degraded||state.dns_missing?.length;
  status.textContent=state.pending||state.drift?uiText("Проверьте маршруты"):active?uiText("Включено")+' · '+routeCount(state.owned.length):uiText("Выключено");
  status.className=problem?'exit-warning':active?'exit-ok':'';
 }
 function receivers(){
  const lan=data.lan_access||{};
  const peers=new Map(data.tailscale.peers.map(p=>[String(p.ID),p]));
  const devices=lan.mode==='selected'?(lan.devices||[]):[];
  const rows=devices.map((device,i)=>{
   const id=lan.xkeen_sources?.[device],peer=id&&peers.get(id);
   const disabled=lan.device_modes?.[device]==='deny';
   const label=disabled?uiText("Запрещено"):id===undefined?uiText("Как в режиме доступа"):
    !id?uiText("Не принимать"):!peer?uiText("Узел недоступен")+' · '+id:
    [peer.HostName||address(peer),!peer.Online?uiText("Не в сети"):''].filter(Boolean).join(' · ');
   const [ip,mac]=device.split(' ');
   const grants=data.xkeen_grants?.[device];
   const routes=lan.peer_routes?.['@'+id]||[];
   const summary=disabled?'':Number.isSafeInteger(grants)&&grants>=0?uiText("Разрешено маршрутов")+' · '+grants:
    id&&peer?.Online?routeCount(routes.length):'';
   return `<li><button type="button" class="text-link" data-xkeen-client="${i}">
    <span><bdi>${E(ip)}</bdi><small>${E(mac)}</small></span><bdi>${E(label)}${summary?`<small>${E(summary)}</small>`:''}</bdi>${icon('arrow')}
   </button></li>`;
  });
  return `<section id="xkeen-receive" aria-labelledby="receive-title">
   <h3 id="receive-title">${uiText("Устройства и источники")}</h3>
   <p class="muted small">${rows.length?uiText("Нажмите на устройство, чтобы выбрать роутер с XKeen или отключить приём его маршрутов."):uiText("В разделе «Доступ устройств» добавьте устройство и выберите источник маршрутов XKeen.")}</p>
   ${rows.length?`<ul>${rows.join('')}</ul>`:''}
   <a href="#lan-access">${uiText("Настроить доступ устройств")}</a>
  </section>`;
 }
 function view(xkeenPage=false){
  const acceptHelp=xkeenPage?uiText("Общая настройка Tailscale. Роутер принимает все разрешённые подсети. Доступ для устройств задаётся отдельно."):
   uiText("Использовать разрешённые сервером маршруты других устройств без выбора Exit Node.");
  const accept=`<form id="accept-routes-form">
   ${check('accept_routes',uiText("Принимать маршруты"),acceptHelp,data.tailscale.prefs.RouteAll)}
   <div id="accept-lan" class="note warn" hidden>${uiText("Для доступа устройств из LAN нужен приём маршрутов. Сначала измените правила в разделе")} <a href="#lan-access">${uiText("Доступ устройств")}</a>.</div>
   <div class="form-actions"><button type="submit">${uiText("Сохранить приём маршрутов")}</button></div>
  </form>`;
  if(!supported())return `<section class="surface">${accept}</section>`;
  const egress=`<div id="egress-section"><p class="muted">${uiText("Получение политик подключений…")}</p></div>`;
  const publish=`<section class="surface" id="public-routes" aria-labelledby="public-title" ${xkeenPage&&receiveOpen?'hidden':''}>
    <div class="section-heading"><h2 id="public-title">${xkeenPage?uiText("Раздача маршрутов"):uiText("Через этот роутер")}</h2>
     <button type="button" class="icon-button" id="public-refresh" title="${uiText("Обновить")}" aria-label="${uiText("Обновить")}">${icon('refresh')}</button></div>
    <div id="public-status" role="status"></div><div id="public-error" class="error" role="alert"></div>
    <div id="public-content"></div>
    ${xkeenPage?`<details id="xkeen-egress" class="xkeen-fold"><summary>${uiText("Выход для внешних адресов")}<span id="xkeen-current-egress"></span></summary>${egress}</details>`:''}
   </section>`;
  const receive=`<section class="surface" id="xkeen-incoming" ${xkeenPage&&!receiveOpen?'hidden':''}>
    <h2 tabindex="-1" id="receive-heading">${xkeenPage?uiText("Приём маршрутов"):uiText("Через другие устройства")}</h2>${accept}
    ${xkeenPage&&data.xkeen_lan===true?receivers():''}
    ${xkeenPage?'':'<div class="keyline"></div>'+egress}
   </section>`;
  return `<div class="${xkeenPage?'xkeen-directions':'split'}" id="route-directions">${xkeenPage?publish+receive:receive+publish}</div>`;
 }
 function manualPrefix(value){
  if(value.includes('/'))return value;
  if(/^\d+(?:\.\d+){3}$/.test(value))return value+'/32';
  if(value.includes(':')&&/^[a-f0-9:.]+$/i.test(value))return value+'/128';
  return value;
 }
 function manualParams(values,form){
  const manual=values.routes.split(/[\n,]+/).map(x=>x.trim()).filter(Boolean).map(manualPrefix);
  return {routes:[...new Set([...manual,...(form.managedRoutes||[])])]};
 }
 function updateManual(state){
  const form=$('#routes-form');
  if(!form)return;
  const editor=settingsEditors.get(form.id);
  const old=form.managedRoutes||[],owned=state.owned;
  const unsafe=state.pending||state.drift;
  $('[type=submit]',form).disabled=unsafe;
  $('#manual-protected').hidden=!unsafe;
  form.managedRoutes=owned;
  if(editor.changed())return;
  const previous=form.elements.routes.value.split('\n').filter(x=>x&&!old.includes(x)&&!owned.includes(x));
  form.elements.routes.value=previous.join('\n');
  editor.saved(editor.snapshot());
 }
 function setAccept(state){
  const form=$('#accept-routes-form'),editor=settingsEditors.get(form.id);
  const box=form.elements.accept_routes;
  const status=$('#xkeen-accept-state');
  if(status){
   const accept=state?.accept??data.tailscale.prefs.RouteAll;
   status.textContent=accept?uiText("Приём включён"):uiText("Приём выключен");
   status.className=accept?'exit-ok':'';
  }
  if(state&&(!editor.changed()||state.lan_required&&state.accept)){
   box.checked=state.accept;
   editor.saved(editor.snapshot());
  }
  const required=state?.lan_required===true;
  $('#accept-lan').hidden=!required;
  box.disabled=required&&state.accept;
  $('[type=submit]',form).disabled=box.disabled;
 }
 function entriesOf(text,max=32){
  const lines=text.split(/[,\n]+/).map(x=>x.trim()).filter(Boolean);
  if(lines.length>max)return null;
  const unique=new Set();
  for(const raw of lines){
   if(/[^a-zA-Z0-9./-]/.test(raw))return null;
   const item=raw.toLowerCase(),ip=/^(\d+(?:\.\d+){3})(?:\/(2[4-9]|3[0-2]))?$/.exec(item);
   if(ip){
    const octets=ip[1].split('.').map(Number),bits=Number(ip[2]||32);
    if(octets.some(n=>n>255)||octets.join('.')!==ip[1]||octets[3]%2**(32-bits)!==0)return null;
    unique.add(ip[1]+'/'+bits);
   }else{
    const domain=item.replace(/\.$/,''),parts=domain.split('.');
    if(domain.length>253||parts.length<2||!/^[a-z0-9-]*[a-z]/.test(parts.at(-1))||
     parts.some(x=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x)))return null;
    unique.add(domain);
   }
  }
  return [...unique];
 }
 function matches(params,preview){
  const changes=preview?.changes;
  const extended=imports.has(params);
  const selection=selections.get(params);
  const compact=selection&&Object.hasOwn(params,'compact');
  if(!preview?.id||!Array.isArray(changes)||changes.length!==(compact?11:selection?10:extended?6:3))return false;
  const [toggle,entries,announced,xkeen,automatic,imported]=changes;
  if(selection){
   const expected=[['Сервисы XKeen',params.services],['Адреса выбранных сервисов',selection.values],
    ['Исключения из раздачи',params.exclusions],['Лимит внешних маршрутов',params.limit]];
   if(compact)expected.push(['Объединять соседние адреса',params.compact]);
   if(expected.some(([name,after],i)=>changes[i+6]?.name!==name||JSON.stringify(changes[i+6].after)!==JSON.stringify(after)))return false;
  }
  if(extended&&(xkeen?.name!=='Раздавать маршруты XKeen'||xkeen.after!==params.xkeen||
    automatic?.name!=='Обновлять из XKeen автоматически'||automatic.after!==params.xkeen_auto||
    imported?.name!=='Адреса из XKeen'||JSON.stringify(imported.after)!==JSON.stringify(imports.get(params))))return false;
  return toggle?.name==='Раздавать маршруты'&&toggle.after===params.enabled&&
   entries?.name==='Список адресов и доменов'&&JSON.stringify(entries.after)===JSON.stringify(params.entries)&&
   announced?.name==='Объявляемые подсети'&&items(announced.after,64)&&
   announced.after.every(x=>!x.endsWith('/0')&&/^[\da-fA-F:.]+\/\d+$/.test(x));
 }
 function serviceLabels(params,ids){
  const catalog=selections.get(params)?.catalog;
  return ids.map(id=>{
   const service=catalog?.find(s=>s.id===id);
   return service?service.name+(service.preset?' ('+uiText("Шаблон")+')':''):id;
  });
 }
 function importAvailable(state){
  if(!['xkeen','xkeen_auto','xkeen_saved','xkeen_import'].some(k=>Object.hasOwn(state,k)))return false;
  const source=state.xkeen_import;
  if(!source||typeof state.xkeen!=='boolean'||typeof state.xkeen_auto!=='boolean'||
   !items(state.xkeen_saved,state.compact===true?64:32)||!items(source.entries,512)||
   !['ready','available'].every(k=>typeof source[k]==='boolean')||
   !['rules','skipped','apex'].every(k=>Number.isSafeInteger(source[k])&&source[k]>=0))throw malformed();
  return true;
 }
 function importIssue(source,manual,compact=false){
  if(!source.available)return uiText("Не удалось прочитать правила XKeen. Проверьте конфигурацию Xray.");
  if(!source.entries.length)return uiText("В XKeen нет подходящих внешних адресов для раздачи.");
  if(new Set([...source.entries,...manual]).size>(compact?64:32))return compact?
   uiText("Активных записей больше 64. Выберите отдельные адреса вместо полного импорта."):
   uiText("Активных записей больше 32. Выберите нужные адреса и скопируйте их в ручной список без автообновления.");
  if(!source.ready)return uiText("Для раздачи выберите и примените «XKeen — по правилам роутера».");
  return '';
 }
 function importPanel(state,modern=false){
  const source=state.xkeen_import;
  const count=source.entries.length;
  const switches=modern?'':`${check('xkeen',uiText("Раздавать маршруты XKeen"),uiText("При каждом сохранении панель заново импортирует все подходящие адреса. Ручной список включается отдельно. Нужна политика «XKeen — по правилам роутера»."),state.xkeen)}
    ${automaticSwitch(state)}
    <p class="note warn" id="xkeen-issue" role="status" hidden></p>`;
  return `<section id="public-xkeen" aria-label="XKeen">
   ${switches}
   ${source.available?`<p class="muted small">${uiText("Проверено правил")} · ${source.rules} &nbsp; ${uiText("Пропущено целей")} · ${source.skipped} &nbsp; ${uiText("Только корневой домен")} · ${source.apex}</p>`:''}
   <p class="muted small">${uiText("Для domain: публикуется только указанный домен без поддоменов. Маршруты нужно одобрить на сервере.")}</p>
   ${source.available&&count?`<details id="xkeen-preview"><summary>${uiText("Предпросмотр импорта")} · ${count}</summary>
    <p class="muted small">${modern?uiText("Отметьте адреса для копирования. Чтобы раздавать только их, выберите режим «Сервисы и свои адреса»."):uiText("Отметки нужны только для копирования. Чтобы раздавать выбранные адреса, включите ручной список и выключите раздачу из XKeen.")}</p>
    <div class="xkeen-choices">${source.entries.map((entry,i)=>`<label class="lan-combine"><input type="checkbox" data-copy-index="${i}"><bdi>${E(entry)}</bdi></label>`).join('')}</div>
    <button type="button" id="xkeen-copy" disabled>${uiText("Скопировать в ручной список")}</button>
    <p class="small" role="status" id="xkeen-copy-status"></p>
   </details>`:''}
   ${state.xkeen_saved.length?`<details id="xkeen-saved"><summary>${uiText("Сохранённые адреса XKeen")} · ${state.xkeen_saved.length}</summary><ul>${state.xkeen_saved.map(entry=>`<li><bdi>${E(entry)}</bdi></li>`).join('')}</ul></details>`:''}
  </section>`;
 }
 function automaticSwitch(state){
  return check('xkeen_auto',uiText("Обновлять из XKeen автоматически"),uiText("Панель опубликует и будущие подходящие адреса без повторного подтверждения."),state.xkeen_auto);
 }
 function sharing(form){
  const {sharing,source,enabled,xkeen}=form.elements;
  if(!sharing)return {enabled:enabled.checked,xkeen:xkeen?.checked};
  return {enabled:sharing.checked&&source.value!=='all',xkeen:sharing.checked&&source.value!=='selected'};
 }
 function bindImport(form,source){
  const {xkeen,xkeen_auto:auto,entries,compact}=form.elements;
  const issue=$('#xkeen-issue',form),copy=$('#xkeen-copy',form),status=$('#xkeen-copy-status',form);
  const selected=()=>$$('[data-copy-index]:checked',form);
  function update(){
   const active=sharing(form);
   const problem=importIssue(source,active.enabled?entriesOf(entries.value)||[]:[],compact?.checked);
   issue.textContent=problem;
   issue.hidden=!problem||(!xkeen&&!active.xkeen);
   // A previous import must be removable even when the rules are gone.
   if(xkeen)xkeen.disabled=!!problem&&!xkeen.checked;
   auto.disabled=!active.xkeen;
   if(copy)copy.disabled=!selected().length;
  }
  xkeen?.addEventListener('input',()=>{if(!xkeen.checked)auto.checked=false});
  form.addEventListener('input',update);
  $('.draft-actions button',form).addEventListener('click',()=>{
   for(const box of selected())box.checked=false;
   if(status)status.textContent='';
   update();
  });
  if(copy)copy.onclick=()=>{
   const manual=entriesOf(entries.value),picked=selected();
   if(!manual){status.textContent=uiText("Сначала исправьте ручной список.");return}
   const chosen=picked.map(box=>source.entries[box.dataset.copyIndex]);
   const combined=entriesOf([...new Set([...manual,...chosen])].join('\n'));
   if(!combined){
    status.textContent=uiText("В ручном списке можно сохранить до 32 записей. Список не изменён.");
    return;
   }
   entries.value=combined.join('\n');
   for(const box of picked)box.checked=false;
   entries.dispatchEvent(new Event('input',{bubbles:true}));
   status.textContent=uiText("В ручном списке")+' · '+combined.length+' / 32';
  };
  update();
 }
 function serviceCatalog(state,extended){
  if(!['catalog','services','service_entries','exclusions','service_ready','limit','compact','available_slots','candidate_count'].some(key=>Object.hasOwn(state,key)))return null;
  if(['compact','available_slots','candidate_count'].some(key=>Object.hasOwn(state,key))&&
     (typeof state.compact!=='boolean'||![state.available_slots,state.candidate_count].every(n=>Number.isSafeInteger(n)&&n>=0&&n<=64)))throw malformed();
  const list=state.catalog;
  if(!extended||!Array.isArray(list)||list.length>1024||typeof state.service_ready!=='boolean'||
    !items(state.services,32)||!items(state.service_entries,32)||!items(state.exclusions,64)||
    !Number.isSafeInteger(state.limit)||state.limit<1||state.limit>62||
    list.some(s=>!s||!items([s.id,s.name],2)||!items(s.entries,512)||
     typeof s.geo!=='boolean'||!Number.isSafeInteger(s.skipped)||s.skipped<0||
     s.preset!==undefined&&typeof s.preset!=='boolean'))throw malformed();
  const ids=new Set(list.map(s=>s.id));
  if(ids.size!==list.length||new Set(state.services).size!==state.services.length)throw malformed();
  // Never discard a previously selected service just because its source disappeared.
  const missing=state.services.filter(id=>!ids.has(id)).map(id=>({id,name:id,entries:[],missing:true}));
  return [...missing,...list].map((s,i)=>({...s,field:'service_'+i,selected:state.services.includes(s.id)}));
 }
 function servicePanel(state,catalog){
  const search=uiText("Поиск по имени или адресу");
  const rows=catalog.map((s,i)=>{
   const source=s.missing?uiText("Сервис недоступен. Снимите отметку или обновите список."):
    s.preset?uiText("Шаблон"):s.geo?uiText("Из базы GeoSite"):uiText("Из правил XKeen");
   return `<div class="service-row">
    <div class="service-choice"><label class="lan-combine">
     <input type="checkbox" name="${s.field}" data-service="${i}" ${s.selected?'checked':''}>
     <span><bdi>${E(s.name)}</bdi><small>${source}${s.skipped?' · '+uiText("Пропущено целей")+' '+s.skipped:''}</small></span>
    </label>
    ${s.entries.length?`<button type="button" class="text-link" data-expand="${i}" aria-expanded="false" aria-controls="service-items-${i}" aria-label="${uiText("Адреса")} · ${E(s.name)} · ${s.entries.length}">${uiText("Адреса")} · ${s.entries.length}</button>`:''}</div>
    <div id="service-items-${i}" class="service-items" hidden></div>
    ${!s.entries.length&&!s.missing?`<p class="muted small">${uiText("Нет подходящих адресов")}</p>`:''}
   </div>`;
  });
  return `<details id="xkeen-catalog" class="xkeen-fold">
   <summary id="public-services-heading">${uiText("Сервисы XKeen")} <span id="service-count" class="pill"></span></summary>
   <section id="public-services" aria-labelledby="public-services-heading">
   <p id="service-help" class="muted small"></p>
   ${catalog.length>5?`<input type="search" class="search" id="service-search" aria-label="${search}" placeholder="${search}" autocomplete="off" spellcheck="false">`:''}
   <div id="service-list">${rows.join('')}</div>
   <p class="muted small" id="service-empty" hidden>${uiText("Нет совпадений")}</p>
   <p class="small" role="status" id="service-copy-status"></p>
   ${catalog.some(s=>s.preset)?`<p class="muted small">${uiText("Шаблоны содержат только отдельные домены. Для выхода через прокси нужны подходящие правила XKeen на роутере.")}</p>`:''}
   ${state.service_entries.length?`<details id="service-saved"><summary>${uiText("Сохранённые адреса сервисов")} · ${state.service_entries.length}</summary><ul>${state.service_entries.map(v=>`<li><bdi>${E(v)}</bdi></li>`).join('')}</ul></details>`:''}
   <p class="muted small" id="service-total" aria-live="polite"></p>
  </section></details>`;
 }
 function exclusionPanel(state){
  const compact=Object.hasOwn(state,'compact')?`${check('compact',uiText("Объединять соседние адреса"),uiText("Сокращает число маршрутов без добавления лишних IP. Новые подсети могут потребовать одобрения на сервере."),state.compact)}
   <p class="muted small" id="compact-status">${uiText("Доступно для раздачи")} · ${state.available_slots} &nbsp; ${uiText("Можно сэкономить маршрутов")} · ${state.candidate_count}</p>`:'';
  return `<details class="xkeen-fold" id="service-options">
   <summary>${uiText("Дополнительные настройки")} <span id="service-options-count" class="pill" hidden></span></summary>
   ${compact}
   <div id="service-limits">
   <label>${uiText("Исключения из раздачи")}<textarea name="exclusions" rows="3" spellcheck="false" autocapitalize="off" autocomplete="off" aria-describedby="exclusions-help">${E(state.exclusions.join('\n'))}</textarea></label>
   <p class="muted small" id="exclusions-help">${uiText("До 64 строк. Точный домен исключает только это имя. IPv4 или сеть /24–/32 исключает адреса и для других доменов, в том числе после обновления DNS.")}</p>
   <label>${uiText("Лимит внешних маршрутов")}<input type="number" name="limit" inputmode="numeric" min="1" max="62" step="1" value="${state.limit}" required aria-describedby="limit-help"></label>
   <p class="muted small" id="limit-help">${uiText("От 1 до 62 маршрутов после разрешения доменов по DNS. Лимит общий для сервисов и ручного списка.")}</p>
   </div>
  </details>`;
 }
 function sharingControls(state,catalog,manual,warning){
  const paused=!state.enabled&&!state.xkeen&&!state.services.length&&!state.exclusions.length&&
   ['all','combined'].includes(state.paused_source);
  const mode=state.xkeen?state.enabled?'combined':'all':paused?state.paused_source:'selected';
  return `${check('sharing',uiText("Раздавать маршруты"),uiText("Маршруты нужно одобрить на сервере."),state.xkeen||state.enabled)}
   ${warning}
   <label>${uiText("Что раздавать")}
    <select name="source" aria-describedby="source-help">
     <option value="selected" ${mode==='selected'?'selected':''}>${uiText("Сервисы и свои адреса")}</option>
     <option value="all" ${mode==='all'?'selected':''}>${uiText("Правила XKeen")}</option>
     <option value="combined" ${mode==='combined'?'selected':''}>${uiText("Правила XKeen и свои адреса")}</option>
    </select>
   </label>
   <p class="muted small" id="source-help"></p>
   <button type="button" class="text-link" id="xkeen-configure" aria-controls="xkeen-egress" hidden>${uiText("Выбрать выход через XKeen")}</button>
   <div id="xkeen-automatic">${automaticSwitch(paused?{xkeen_auto:state.paused_auto===true}:state)}</div>
   <p class="note warn" id="xkeen-issue" role="status" hidden></p>
   <p class="note warn" id="service-issue" role="status" hidden></p>
   ${servicePanel(state,catalog)}
   <details class="xkeen-fold" id="manual-list">
    <summary>${uiText("Свои адреса и домены")} <span class="pill" id="manual-count"></span></summary>
    <p class="muted small" id="manual-inactive" hidden>${uiText("Список сохранится без раздачи. Чтобы включить его вместе с импортом, выберите «Правила XKeen и свои адреса».")}</p>
    ${manual}
   </details>
   <details class="xkeen-fold" id="full-import">
    <summary>${uiText("Адреса из XKeen")} <span class="pill">${state.xkeen_import.entries.length}</span></summary>
    ${importPanel(state,true)}
   </details>
   ${exclusionPanel(state)}`;
 }
 function selectionOf(form,state,catalog){
  const {exclusions,limit,compact}=form.elements;
  const {enabled,xkeen}=sharing(form);
  const picked=catalog.filter(s=>form.elements[s.field].checked);
  const services=picked.map(s=>s.id).sort();
  const preserve=!enabled&&JSON.stringify(services)===JSON.stringify([...state.services].sort());
  const values=preserve?state.service_entries:[...new Set(picked.flatMap(s=>s.entries))].sort();
  const except=entriesOf(exclusions.value,64);
  let issue='';
  if(xkeen&&(picked.length||exclusions.value.trim()))issue=uiText("Для полного импорта снимите отметки с сервисов и очистите исключения.");
  else if(!except)issue=uiText("Проверьте исключения. Укажите до 64 точных доменов, IPv4 или сетей /24–/32.");
  else if(!preserve&&picked.some(s=>!s.entries.length))issue=uiText("Список сервисов XKeen изменился. Обновите страницу и проверьте выбор.");
  else if(services.length>32)issue=uiText("Выберите не больше 32 сервисов.");
  else if(values.length>32)issue=uiText("У выбранных сервисов больше 32 адресов. Снимите отметку с сервиса и скопируйте только нужные адреса в ручной список.");
  else if(!preserve&&picked.length&&(!state.xkeen_import.available||!state.service_ready))issue=uiText("Для выбранных сервисов нужен работающий выход через XKeen.");
  const params={services,exclusions:except,limit:limit.valueAsNumber};
  if(compact)params.compact=compact.checked;
  return {params,values,issue};
 }
 function bindServices(form,state,catalog){
  const {entries,exclusions,limit,source}=form.elements;
  const list=$('#service-list',form),search=$('#service-search',form),issue=$('#service-issue',form),status=$('#service-copy-status',form);
  const boxes=$$('[data-service]',form),rows=$$('.service-row',form);
  for(const box of boxes)box.removeAttribute('role');
  function filter(){
   const query=search.value.toLowerCase().trim();
   catalog.forEach((s,i)=>rows[i].hidden=![s.name,...s.entries].some(v=>v.toLowerCase().includes(query)));
   $('#service-empty',form).hidden=rows.some(row=>!row.hidden);
  }
  if(search){
   search.oninput=filter;
   search.onkeydown=event=>{if(event.key==='Enter')event.preventDefault()};
  }
  list.onclick=event=>{
   const button=event.target.closest('button');
   if(!button)return;
   if(button.hasAttribute('data-expand')){
    const i=button.dataset.expand,items=$('#service-items-'+i,list);
    if(!items.childElementCount)items.innerHTML=catalog[i].entries.map((v,j)=>`<div><bdi>${E(v)}</bdi><button type="button" class="text-link" data-add="${i}" data-index="${j}" aria-label="${uiText("В ручной список")} · ${E(v)}">${uiText("В ручной список")}</button></div>`).join('');
    items.hidden=!items.hidden;
    button.setAttribute('aria-expanded',String(!items.hidden));
   }else if(button.hasAttribute('data-add')){
    const entry=catalog[button.dataset.add].entries[button.dataset.index];
    const manual=entriesOf(entries.value);
    if(!manual){status.textContent=uiText("Сначала исправьте ручной список.");return}
    const combined=entriesOf([...new Set([...manual,entry])].join('\n'));
    if(!combined){status.textContent=uiText("В ручном списке можно сохранить до 32 записей. Список не изменён.");return}
    entries.value=combined.join('\n');
    entries.dispatchEvent(new Event('input',{bubbles:true}));
    status.textContent=uiText("В ручном списке")+' · '+combined.length+' / 32 · '+entry;
   }
  };
  function update(){
   const {params,issue:problem,values}=selectionOf(form,state,catalog);
   $('#service-count',form).textContent=params.services.length+' / '+catalog.length;
   $('#service-total',form).textContent=uiText("Адреса выбранных сервисов")+' · '+values.length+' / 32';
   const full=source.value!=='selected';
   const locked=params.services.length>0||!!exclusions.value.trim();
   for(const option of source.options)option.disabled=option.value!=='selected'&&locked;
   const active=form.elements.sharing.checked;
   const hint=full?uiText("При сохранении панель заново импортирует подходящие адреса из правил XKeen."):
    locked?uiText("Для полного импорта снимите отметки с сервисов и очистите исключения."):
    uiText("Выберите сервисы или добавьте свои адреса. Для собственных адресов XKeen не требуется.");
   $('#source-help',form).textContent=!active&&(state.enabled||state.xkeen)?uiText("После применения раздача сервисов, своих адресов и правил XKeen остановится."):hint;
   $('#xkeen-automatic',form).hidden=!full||!active;
   $('#xkeen-configure',form).hidden=full?state.xkeen_import.ready:state.service_ready;
   $('#xkeen-catalog',form).hidden=full;
   $('#manual-inactive',form).hidden=source.value!=='all';
   $('#manual-count',form).textContent=(entriesOf(entries.value)?.length??'–')+(source.value==='all'?' · '+uiText("Выключено"):'');
   $('#service-help',form).textContent=!state.xkeen_import.available||!state.service_ready?
    uiText("Для выбранных сервисов нужен работающий выход через XKeen."):uiText("Перед применением проверьте IP в строке «Объявляемые подсети».");
   const summary=$('#service-options-count',form);
   summary.hidden=full||!params.exclusions?.length;
   summary.textContent=uiText("Исключения из раздачи")+' · '+(params.exclusions?.length??'–');
   issue.textContent=problem;
   issue.hidden=!issue.textContent;
   boxes.forEach((box,i)=>box.disabled=!box.checked&&(full||!state.xkeen_import.available||!state.service_ready||!catalog[i].entries.length));
   exclusions.disabled=full&&!exclusions.value.trim();
   limit.disabled=full;
   $('#service-limits',form).hidden=full;
   $('#service-options',form).hidden=full&&!form.elements.compact;
  }
  form.addEventListener('input',event=>{if(event.target!==search)status.textContent='';update()});
  $('#xkeen-configure',form).onclick=()=>{
   const fold=$('#xkeen-egress');
   fold.open=true;
   ($('select',fold)||$('summary',fold)).focus();
  };
  limit.addEventListener('invalid',()=>{$('#service-options',form).open=true});
  $('.draft-actions button',form).addEventListener('click',()=>{
   status.textContent='';
   if(search){search.value='';filter()}
   update();
  });
  update();
 }
 function draw(root,state){
  const extended=importAvailable(state);
  const catalog=serviceCatalog(state,extended);
  const warnings=[];
  if(state.pending)warnings.push(uiText("Результат предыдущей записи неизвестен. Сверьте маршруты перед повторным применением."));
  if(state.drift)warnings.push(uiText("Объявленные маршруты изменены вне панели. Проверьте список и примените нужные настройки."));
  if(state.dns_missing?.length){
   if(!items(state.dns_missing,64)||!Number.isSafeInteger(state.dns_checked)||
     state.dns_checked<state.dns_missing.length||state.dns_checked>64)throw malformed();
   const names=state.dns_missing.map(name=>`<bdi>${E(name)}</bdi>`).join(', ');
   const title=uiText("Пропущены домены без подходящего IPv4")+' ('+state.dns_missing.length+' / '+state.dns_checked+')';
   warnings.push(state.dns_missing.length>3?`<details><summary>${title}</summary>${names}</details>`:`${title}<br>${names}`);
  }else if(state.degraded)warnings.push(uiText("Часть адресов недоступна для раздачи. Проверьте DNS, работу XKeen и лимит маршрутов."));
  const warning=warnings.length?`<div class="note warn">${warnings.join(' ')}</div>`:'';
  const owned=state.owned.length?`<details id="public-owned"><summary>${uiText("Адреса под управлением панели")} · ${state.owned.length}</summary><ul>${state.owned.map(cidr=>`<li>${E(cidr)}</li>`).join('')}</ul></details>`:'';
  // A single editor owns manual entries, service selections and import state.
  // Keep the subnet editor's ownership checks even when only showing a summary.
  if(page==='routes'&&extended){
   const names=catalog?.filter(s=>s.selected).map(s=>s.name)||[];
   root.innerHTML=`<div id="xkeen-summary">
    ${pairs([[uiText("Раздача маршрутов"),uiText(state.enabled||state.xkeen?"Включено":"Выключено")],
     [uiText("Сервисы XKeen"),state.xkeen?uiText("Все маршруты из XKeen"):E(names.join(', ')||'—')],
     [uiText("Ручные записи"),String(state.entries.length)+(state.entries.length&&!state.enabled?' · '+uiText("Выключено"):'')]])}
    ${warning}
    <p class="muted small">${uiText("Ручные адреса и сервисы настраиваются в разделе XKeen. Для раздачи своих адресов устанавливать XKeen не требуется.")}</p>
    <a class="button-link" href="#xkeen">${uiText("Открыть XKeen")}</a>
   </div>${owned}`;
   setAccept(state);
   updateManual(state);
   return;
  }
  const manual=`<label>${uiText("Список адресов и доменов")}<textarea name="entries" rows="4" placeholder="example.org" spellcheck="false" autocapitalize="off" autocomplete="off" aria-describedby="public-help public-error">${E(state.entries.join('\n'))}</textarea></label>
   <p class="muted small" id="public-help">${uiText("По одной записи в строке, до 32 точных доменов, внешних IPv4 или сетей /24–/32. Поддомены указывайте отдельно. Всего до 64 маршрутов с учётом ручных.")}</p>
   <p class="muted small">${uiText("Роутер обновляет IPv4 доменов по DNS. Сайты с общим IP тоже могут сменить маршрут. Проверьте одобрение и доступ в Headscale или Tailscale.")}</p>`;
  root.innerHTML=`<form id="public-routes-form">
   ${catalog?sharingControls(state,catalog,manual,warning):
    warning+check('enabled',uiText("Раздавать маршруты"),uiText("Предоставить доступ к выбранным адресам через этот роутер без раздачи всего интернета."),state.enabled)+manual+(extended?importPanel(state):'')}
   <div class="form-actions"><button type="submit" class="primary">${uiText("Проверить и применить")}</button></div>
  </form>
  ${owned}`;
  const form=$('#public-routes-form',root),error=$('#public-error'),input=form.elements.entries;
  decorateFields(form);
  const names=catalog?['sharing','source','entries','xkeen_auto']:extended?['enabled','entries','xkeen','xkeen_auto']:['enabled','entries'];
  if(catalog)names.push('exclusions','limit',...catalog.map(s=>s.field));
  if(catalog&&Object.hasOwn(state,'compact'))names.push('compact');
  bindSettingsForm(form,names,'public_routes',({entries,xkeen_auto,compact})=>{
   const {enabled,xkeen}=sharing(form);
   const values=entriesOf(entries);
   const selection=catalog&&selectionOf(form,state,catalog);
   if(selection?.issue){
    const hint=$('#service-issue',form);
    hint.hidden=false;
    hint.textContent=selection.issue;
    hint.scrollIntoView({block:'center'});
    return null;
   }
   if(!values||enabled&&!values.length&&!selection?.values.length){
    if(catalog){
     if(values&&form.elements.source.value==='selected'){
      const hint=$('#service-issue',form);
      hint.textContent=uiText("Выберите хотя бы один сервис или добавьте свой адрес.");
      hint.hidden=false;
      $('#xkeen-catalog',form).open=true;
      $('#xkeen-catalog summary',form).focus();return null;
     }
     $('#manual-list',form).open=true;
    }
    error.textContent=uiText("Укажите до 32 точных доменов, внешних IPv4 или сетей от /24 до /32.");
    input.setAttribute('aria-invalid','true');input.focus();return null;
   }
   const params={enabled,entries:values,revision:state.revision};
   if(extended){
    if(xkeen&&importIssue(state.xkeen_import,enabled?values:[],compact)){
     $('#xkeen-issue',form).scrollIntoView({block:'center'});
     (form.elements.source||form.elements.xkeen).focus({preventScroll:true});
     return null;
    }
    params.xkeen=xkeen;params.xkeen_auto=xkeen&&xkeen_auto;
    imports.set(params,xkeen?state.xkeen_import.entries:[]);
   }
   if(selection){
    Object.assign(params,selection.params);
    selections.set(params,{values:selection.values,catalog});
   }
   return params;
  });
  const clear=()=>{error.textContent='';input.removeAttribute('aria-invalid')};
  form.oninput=clear;
  $('.draft-actions button',form).addEventListener('click',clear);
  if(extended)bindImport(form,state.xkeen_import);
  if(catalog)bindServices(form,state,catalog);
  shareStatus(state);
  setAccept(state);
  updateManual(state);
 }
 function load(){
  const root=$('#public-content');
  if(!root)return;
  root.ready=readRoutes(root,++generation,session);
  return root.ready;
 }
 async function readRoutes(root,request,owner){
  const current=()=>root.isConnected&&generation===request&&owner===session&&session.authenticated;
  const status=$('#public-status'),error=$('#public-error'),button=$('#public-refresh');
  settingsEditors.delete('public-routes-form');
  root.replaceChildren();
  error.textContent='';
  button.disabled=true;
  root.setAttribute('aria-busy','true');
  status.textContent=job?uiText("Выполняется"):uiText("Загрузка…");
  const share=$('#xkeen-share-state');
  if(share){share.textContent=status.textContent;share.className=''}
  if(job)return;
  try{
   const state=await api('/api/public-routes');
   if(!current())return;
   if(typeof state?.revision!=='string'||!/^[a-f0-9]{64}$/.test(state.revision)||!items(state.entries,32)||!items(state.owned,64)||
    !['enabled','accept','lan_required','pending','drift','degraded'].every(k=>typeof state[k]==='boolean'))throw malformed();
   draw(root,state);
  }catch(e){
   if(!current())return;
   error.textContent=e.status===404?uiText("Обновите панель для работы с публичными маршрутами."):e.message;
   if(share)share.textContent=uiText("Нет данных");
  }finally{
   if(current()){
    status.textContent='';
    button.disabled=false;
    root.setAttribute('aria-busy','false');
   }
  }
 }
 function bind(){
  const button=$('#public-refresh');
  if(!button)return;
  button.onclick=()=>{
   if(settingsEditors.get('public-routes-form')?.changed()&&!window.confirm(uiText("Обновить данные и сбросить несохранённые изменения?")))return;
   void load();
  };
  if($('#xkeen-to-receive')){
   if($('#domain-sites'))void domainView();
   $('#xkeen-to-receive').onclick=()=>showDirection(true);
   $('#xkeen-to-share').onclick=()=>showDirection(false);
   setAccept(null);
  }
  const clients=data.lan_access?.devices||[];
  $$('[data-xkeen-client]').forEach(button=>button.onclick=()=>{
   clientTarget={button,device:clients[Number(button.dataset.xkeenClient)]};
   location.hash='lan-access';
  });
  void load();
  void loadEgress();
 }
 let clientTarget=null;
 function takeClient(){
  const target=clientTarget;
  clientTarget=null;
  return target?.button.isConnected?target.device:null;
 }
 return {view,xkeenView,takeClient,bind,manualParams,matches,serviceLabels,load,pending:j=>job===j,start(j){job=j;void load()},finish(){job=null;void load();void refresh()},reset(){job=null;clientTarget=null;receiveOpen=false;generation++}};
})();

function routesView(){const p=data.tailscale.prefs;return intro(uiText("Подсети и DNS"),uiText("Управление маршрутами клиента без перезаписи остальных параметров."), `<a class="button-link" href="#lan-access">${uiText("Настроить доступ устройств")}</a>`)+publicRoutes.view()+`<div class="split"><section class="surface"><h2>${uiText("Маршруты подсетей")}</h2><form id="routes-form"><label>${uiText("Подсети за этим роутером")}<textarea name="routes" spellcheck="false" placeholder="192.168.10.0/24">${E((p.AdvertiseRoutes||[]).filter(x=>!x.endsWith('/0')).join('\n'))}</textarea></label><p class="muted small">${uiText("Для локальных сетей и отдельных адресов. Укажите по одной записи в строке. Для IP без маски панель добавит /32 или /128. Разрешите маршруты на сервере.")}</p><div id="manual-protected" class="note warn" hidden>${uiText("Сначала сверьте раздачу публичных маршрутов и обновите список.")}</div><button type="submit" class="primary">${uiText("Проверить маршруты")}</button></form><div class="keyline"></div><form id="route-options">${check('snat',uiText("SNAT для маршрутов подсетей"),uiText("Подменять адрес источника при доступе из Tailscale в локальные сети."),!p.NoSNAT)}${check('stateful',uiText("Фильтрация перенаправленных соединений"),uiText("Отслеживать состояния соединений между интерфейсами."),!p.NoStatefulFiltering)}<div class="form-actions"><button type="submit">${uiText("Сохранить параметры")}</button></div></form></section><section class="surface"><h2>${uiText("DNS и доступ")}</h2><form id="dns-form">${check('accept_dns',uiText("Принимать DNS с сервера"),uiText("На Keenetic обычно выключено, чтобы сохранить штатный DNS роутера."),p.CorpDNS)}${check('shields_up',uiText("Блокировать входящие подключения"),uiText("Узел останется в сети, но перестанет принимать входящие подключения от пиров."),p.ShieldsUp)}<div class="form-actions"><button type="submit">${uiText("Сохранить DNS и доступ")}</button></div></form><div class="note">${uiText("Настройки DHCP и DNS в самой KeeneticOS эта панель не заменяет.")}</div><div class="keyline"></div><h3>${uiText("Объявленные другими узлами сети")}</h3>${pairs(data.tailscale.peers.filter(n=>n.PrimaryRoutes?.length).map(n=>[n.HostName,E(n.PrimaryRoutes.join(', '))]))}</section></div>`}
function nativeView(){
 const button=`<a id="native-web-link" href="${E(routerWebURL('/'))}" target="_blank" rel="noopener noreferrer">${uiText("Веб-конфигуратор роутера")}</a><button type="button" id="native-check">${uiText("Проверить подключение")}</button>`;
 return intro(uiText("Подключение Keenetic"),uiText("Регистрация туннеля Tailscale в KeeneticOS."),button)+
  `<div id="native-status" aria-busy="true"><section class="surface muted" role="status">${uiText("Читаю настройки подключения…")}</section></div>`;
}
let nativeRequest=null, nativeJobId=null;
function nativeResult(n){
 if(!n.available)return `<section class="surface"><h2>${uiText("Не удалось проверить подключение")}</h2><p role="alert">${E(panelMessage(n.error)||uiText("KeeneticOS не вернула состояние интерфейса."))}</p></section>`;
 const routerLink=`<a href="${E(location.protocol+'//'+location.hostname+'/')}" target="_blank" rel="noopener">${uiText("Открыть веб-конфигуратор роутера")}</a>`;
 if(!n.exists)return `<section class="surface"><div class="section-heading"><h2>${E(n.name)}</h2><span class="status-badge warn">${uiText("Отсутствует")}</span></div>
  <p>${uiText("Создайте запись для туннеля")} <code>${E(n.tun)}</code>${uiText(", чтобы KeeneticOS распознавала его в таблице маршрутов.")}</p>
  <form id="native-form"><details><summary>${uiText("Параметры подключения")}</summary>
  <div class="form-grid"><label>${uiText("Название подключения")}<input name="description" value="Tailscale" maxlength="50" required></label>
  <label>MTU<select name="mtu">${[1280,1360,1420,1500].map(m=>`<option>${m}</option>`).join('')}</select></label></div>
  ${check('global',uiText("Показывать в «Приоритетах подключений» Keenetic"),n.priority_available?uiText("Tailscale получит приоритет 1, ниже действующего приоритета основного интернет-подключения."):uiText("KeeneticOS не подтвердила основной выход с более высоким приоритетом. Доступна регистрация туннеля без добавления в этот список."),n.priority_available===true)}
  ${check('save',uiText("Сохранить после перезагрузки"),uiText("Записать подключение в конфигурацию KeeneticOS."),true)}</details>
  <p class="muted small">${uiText("Если туннель уже работает, при его регистрации связь через Tailscale может ненадолго прерваться.")}</p>
  <div class="form-actions"><button class="primary" type="submit" ${nativeJobId?'disabled':''}>${uiText("Создать подключение Tailscale")}</button></div></form></section>`;
 const policies=n.policies||[];
 return `<div class="split"><section class="surface"><div class="section-heading"><h2>${E(n.description||n.name)}</h2><span class="status-badge good">${uiText("Зарегистрировано")}</span></div>
  ${pairs([[uiText("Интерфейс KeeneticOS"),E(n.name)],[uiText("Тип"),'OpkgTun'],[uiText("Интерфейс Linux"),E(n.tun)],[uiText("Состояние"),n.connected?uiText("Подключён"):uiText("Отключён")],['MTU',E(n.mtu)],[uiText("В «Приоритетах подключений»"),n.global?uiText("Да"):uiText("Нет")]])}
  ${routerLink}</section><section class="surface"><h2>${uiText("Связанные политики")}</h2>
  ${policies.length?pairs(policies.map(p=>[p.name,`${uiText("Таблица")} `+E(p.table)])):`<p class="muted">${uiText("Политик с этим подключением пока нет.")}</p>`}</section></div>`;
}
async function checkNativeConnection(){
 const root=$('#native-status'),button=$('#native-check');
 if(!root||!session.authenticated)return;
 button.disabled=true;button.textContent=uiText("Проверяю…");root.setAttribute('aria-busy','true');
 const oldForm=$('#native-form',root);
 if(oldForm)oldForm.querySelector('[type=submit]').disabled=true;
 if(!nativeRequest)nativeRequest=api('/api/native').finally(()=>{nativeRequest=null;});
 let result;
 try{result=await nativeRequest;}catch(error){result={available:false,error:error.message};}
 if(!root.isConnected||!session.authenticated)return;
 const draft=oldForm?fields(oldForm,['description','mtu','global','save']):null;
 const expanded=oldForm?.querySelector('details').open;
 root.innerHTML=nativeResult(result);
 root.setAttribute('aria-busy','false');
 button.disabled=false;button.textContent=uiText("Проверить подключение");
 const form=$('#native-form',root);
 if(form){
  form.elements.global.disabled=result.priority_available!==true;
  if(draft){
   form.elements.description.value=draft.description;form.elements.mtu.value=draft.mtu;
   if(!form.elements.global.disabled&&!oldForm.elements.global.disabled)form.elements.global.checked=draft.global;
   form.elements.save.checked=draft.save;
   form.querySelector('details').open=expanded;
  }
  form.onsubmit=e=>{
   e.preventDefault();
   if(!nativeJobId&&!nativeRequest)plan('native_create',{description:form.elements.description.value,mtu:Number(form.elements.mtu.value),global:form.elements.global.checked,save:form.elements.save.checked});
  };
 }
 decorateFields(root);
}
function diagnosticsView(){return intro(uiText("Диагностика"),uiText("Проверки выполняются на роутере и не меняют его сетевые настройки."))+`
 ${policyHook.view()}
 <section class="surface"><div class="section-heading"><h2>${uiText("Состояние панели и клиента")}</h2><div class="actions"><button id="check-health" class="primary">${uiText("Проверить состояние")}</button><a href="/api/support-report" download>${uiText("Скачать отчёт")}</a></div></div><p class="muted small">${uiText("Версии компонентов, интерфейс, права доступа и место для обновлений. Отчёт не включает адреса, имена устройств, сервер управления, заметки, журналы и ключи.")}</p><div id="health-result" aria-live="polite"></div></section>
 <div class="split"><section class="surface"><h2>${uiText("Проверки сети")}</h2><div class="node-choice"><div><h3>${uiText("Соединение и DERP")}</h3><p>${uiText("NAT, UDP и доступность серверов ретрансляции.")}</p></div><button data-diag="netcheck">${uiText("Проверить")}</button></div><div class="node-choice"><div><h3>${uiText("Выход в интернет")}</h3><p>${uiText("HTTPS-запрос через")} ${E(data.config.tun)}.</p></div><button data-diag="exit">${uiText("Проверить")}</button></div><div class="node-choice"><div><h3>${uiText("Правила маршрутизации")}</h3><p>${uiText("Просмотр действующих правил IPv4.")}</p></div><button data-diag="routes">${uiText("Показать")}</button></div></section>
 <section class="surface"><h2>${uiText("Проверка устройства")}</h2><form id="ping-form"><label>${uiText("Устройство")}<select name="target">${data.tailscale.peers.map(n=>`<option value="${E(address(n))}">${E(n.HostName)} — ${E(address(n))}</option>`).join('')}</select></label><label>${uiText("Тип проверки")}<select name="kind"><option value="ping">${uiText("Соединение: direct / DERP")}</option><option value="tsmp">${uiText("Туннель WireGuard: TSMP")}</option></select></label><button type="submit" class="primary" ${data.tailscale.peers.length?'':'disabled'}>${uiText("Проверить устройство")}</button></form><div class="note">${uiText("Первая проверка показывает путь к узлу. TSMP дополнительно проверяет обмен пакетами через WireGuard. Доступность отдельного приложения зависит от его настроек и ACL.")}</div><h3>${uiText("Последние операции")}</h3><ul class="job-list">${jobRows()}</ul></section></div>`}
async function loadHealth(){
 const b=$('#check-health');b.disabled=true;
 try{const x=await api('/api/health'),root=$('#health-result');if(!root)return;root.innerHTML=`<div class="table-wrap"><table class="table"><thead><tr><th>${uiText("Проверка")}</th><th>${uiText("Результат")}</th></tr></thead><tbody>${x.checks.map(c=>`<tr><td>${E(uiText(c.label))}</td><td><span class="status-badge ${c.state==='ok'?'good':'warn'}">${c.state==='ok'?uiText("В порядке"):uiText("Проверьте")}</span><p class="muted small">${E(panelMessage(c.detail))}</p></td></tr>`).join('')}</tbody></table></div><p class="muted small">CLI: ${E(x.versions.cli||'—')} ${uiText("· Демон:")} ${E(x.versions.daemon_file||'—')} ${uiText("· Работает:")} ${E(x.versions.running||'—')}<br>${uiText("Память панели:")} ${x.resources.panel_rss_bytes===null?'—':bytes(x.resources.panel_rss_bytes)} ${uiText("· Потоков:")} ${E(x.resources.panel_threads??'—')} ${uiText("· Свободно:")} ${bytes(x.resources.free_bytes)}</p>`}
 catch(error){toast(error.message,true)}finally{b.disabled=false}
}
function logsView(){return intro(uiText("Журналы"),uiText("События панели и доступные журналы клиента. Ключи и секреты скрываются."))+`<section class="surface"><div class="section-heading"><h2>${uiText("События")}</h2><div class="actions"><select id="log-kind" aria-label="${uiText("Выбрать журнал")}"><option value="panel">${uiText("Панель")}</option><option value="client">Tailscale</option></select><button id="load-logs">${uiText("Обновить")}</button></div></div><pre id="logs-output" class="console" tabindex="0" aria-labelledby="log-kind">${uiText("Загрузка…")}</pre></section>`}
function backupsView(){return intro(uiText("Резервные копии"),uiText("Сохранение настроек клиента без переноса секретного ключа устройства."),`<button class="primary" id="create-backup">${uiText("Создать копию")}</button><button id="import-backup">${uiText("Импортировать")}</button><input type="file" id="backup-file" accept="application/json,.json" hidden>`)+`<section class="surface"><h2>${uiText("Сохранённые настройки")}</h2><div id="backup-list" class="muted">${uiText("Загрузка…")}</div><div class="note">${uiText("Копия содержит настройки клиента и подсетей. Выбор Exit node, его объявление и ключ устройства не восстанавливаются автоматически: они управляются отдельно.")}</div></section>`}
function awgView(){
 return intro('AmneziaWG',uiText("Дополнительный режим подключения Tailscale. По умолчанию используется официальный клиент с WireGuard."))+
  `<section id="awg-section" aria-live="polite"><p class="muted">${uiText("Загрузка…")}</p></section>`;
}
function awgPrivacy(){
 return `<p class="muted small awg-privacy">${uiText("Профиль содержит общий ключ. Создавайте и передавайте JSON только в доверенной сети.")}</p>`;
}
function awgSetup(info){
 const tag=info.install_version,known=awgTagPattern.test(tag);
 const downgrade=info.downgrade_from;
 const validSource=!downgrade||(/^\d{1,4}(?:\.\d{1,4}){2}$/.test(downgrade)&&downgrade===data.tailscale.version.split('-')[0]);
 const blocked=info.install_blocked||((!known||!validSource)&&uiText("Не удалось проверить версию"));
 return `<div class="awg-grid awg-setup">
  <section class="surface">
   <div class="section-heading"><h2>${uiText("Клиент Tailscale")}</h2><span class="pill">WireGuard</span></div>
   <p>${uiText("Официальный клиент Tailscale")} ${E(data.tailscale.version.split('-')[0])}</p>
   <p>${uiText("Для AmneziaWG нужна неофициальная сборка Tailscale от LiuTangLei. Панель проверит SHA-256 и перезапустит клиент. Режим WireGuard сохранится.")}</p>
   ${known?`<div class="awg-version"><strong>Tailscale-AWG ${E(tag)}</strong> ${awgNotes(tag)}</div>`:''}
   ${blocked?`<div class="note warn">${E(panelMessage(blocked))}</div>`:downgrade?`<div class="note warn" id="awg-downgrade-note">
    <strong>${uiText("Понижение версии Tailscale")} · ${E(downgrade)} → ${E(tag.slice(1).split('-')[0])}</strong>
    <p>${uiText("В сборке AWG могут отсутствовать новые исправления, в том числе для Tailnet Lock. Сейчас Tailnet Lock выключен. VPN ненадолго отключится.")}</p>
    <label class="awg-consent"><input type="checkbox" autocomplete="off" id="awg-downgrade"><span>${uiText("Понимаю риск и согласен установить более старую версию Tailscale")}</span></label>
   </div>`:`<p class="muted small">${uiText("Соединение с роутером через Tailscale ненадолго прервётся.")}</p>`}
   <div class="actions"><button type="button" class="primary" id="awg-install" ${blocked||downgrade?'disabled':''}>${uiText("Скачать и установить Tailscale-AWG")}</button>
    ${blocked?`<button type="button" id="awg-refresh">${uiText("Проверить ещё раз")}</button>`:''}</div>
  </section>
  <section class="surface">
   <h2>${uiText("Профиль AmneziaWG 3.1")}</h2>
   <p>${uiText("Создайте общий профиль заранее или используйте JSON с другого устройства. Выбрать режим и применить профиль можно после установки Tailscale-AWG.")}</p>
   <button id="awg-create-file" type="button">${uiText("Создать и скачать JSON")}</button>
   ${awgPrivacy()}
  </section>
 </div>`;
}
function awgConnection(info){
 const current={wireguard:'WireGuard',awg2:'AWG v2',awg3:'AWG v3',awg31:'AWG v3.1',external:uiText("Внешнее управление")};
 const active=info.mode!=='wireguard';
 const restore=info.restore_allowed&&!active;
 const heading=`<div class="section-heading"><h2>${uiText("Режим подключения")}</h2><span id="awg-current" class="pill">${E(current[info.mode]||uiText("Нет ответа"))}</span></div>`;
 if(!info.editable||info.trial||info.pending_restart||info.unverified||!info.available){
  const text=info.trial?uiText("Подтвердите новый транспорт или дождитесь возврата прежнего режима."):
   info.unverified?uiText("Не удалось подтвердить установленную сборку Tailscale-AWG. Замена клиента заблокирована."):
   info.available?uiText("Транспорт управляется вне панели или ожидает перезапуска. Параметры сохранены без изменений."):uiText("Не удалось проверить транспорт локального клиента Tailscale.");
  return heading+`<p class="note warn">${E(text)}</p><button type="button" id="awg-refresh">${uiText("Проверить ещё раз")}</button>`;
 }
 return `<div class="awg-grid">
 <section class="surface">${heading}
  <form id="awg-form" autocomplete="off">
   <label>${uiText("Протокол")}<select id="awg-mode"><option value="wireguard">WireGuard</option><option value="awg">AmneziaWG 3.1</option></select></label>
   ${active?`<div class="awg-active"><button type="button" id="awg-export">${uiText("Скачать действующий профиль")}</button></div>`:''}
   <div id="awg-editor">
    <p class="note warn">${uiText("Прямые соединения с обычными клиентами могут прерваться.")}</p>
    <p class="muted small">${active?uiText("Действующий профиль скрыт. Чтобы заменить его, создайте или импортируйте новый."):uiText("Создайте общий профиль или загрузите JSON с другого устройства.")}</p>
    <div class="actions">
     <button type="button" id="awg-generate">${uiText("Создать профиль v3.1")}</button>
     <input id="awg-file" type="file" accept=".json,application/json" hidden><button type="button" id="awg-open">${uiText("Открыть JSON")}</button>
    </div>
    <label>${uiText("Общий профиль AWG")}<input id="awg-json" type="password" autocomplete="new-password" spellcheck="false" maxlength="61440" placeholder="${uiText("Вставьте JSON профиля")}"></label>
    <div class="actions">
     <button type="button" id="awg-save" disabled>${uiText("Скачать JSON")}</button>
     <span id="awg-draft" class="muted small" role="status"></span>
    </div>
    ${awgPrivacy()}
   </div>
   <p class="note" id="awg-guidance"></p>
   <p class="error" role="alert" id="awg-error"></p>
   <div class="form-actions"><button type="submit" class="primary">${uiText("Проверить и применить")}</button></div>
  </form>
 </section>
 <div>
  ${clientUpdateCard()}
  <section class="surface awg-return"><h2>${uiText("Официальный клиент")}</h2>
   <div id="awg-comparison" aria-live="polite">${awgComparison(updateNotices?.client)}</div>
   <p class="muted small">${active?uiText("Сначала скачайте действующий профиль, выберите WireGuard и подтвердите переключение. Затем можно вернуть официальный клиент."):
    restore?uiText("Панель загрузит стабильную версию Tailscale. VPN ненадолго отключится."):uiText("Для возврата проверьте подключение к Tailscale.")}</p>
   <button type="button" id="awg-restore" ${restore?'':'disabled'}>${uiText("Вернуть официальный клиент")}</button>
  </section>
  <details class="awg-help"><summary>${uiText("Совместимость и доступ к профилю")}</summary>
   <p class="muted small">${uiText("Для прямой связи всем устройствам нужен одинаковый профиль. На обычных клиентах связь может прерваться.")}</p>
   <p class="muted small">${uiText("Через awg sync совместимые узлы, известные роутеру, могут получить общий профиль с ключом защиты заголовков. Используйте AWG только в доверенной сети.")}</p>
  </details>
 </div></div>`;
}
// The server never includes profile material in the dashboard. Fetch a profile
// only after an explicit action, without persisting it in navigation or storage.
function checkedAWGJSON(text){
 let obj;
 try{obj=JSON.parse(text);}catch{}
 if(!obj||typeof obj!=='object'||Array.isArray(obj)||new TextEncoder().encode(text).length>61440)
  throw Error(uiText("Проверьте формат JSON."));
 return text;
}
function downloadAWGProfile(text){
 const url=URL.createObjectURL(new Blob([checkedAWGJSON(text)],{type:'application/json'}));
 const a=document.createElement('a');a.href=url;a.download='tailscale-awg-profile.json';
 document.body.append(a);a.click();a.remove();
 setTimeout(()=>URL.revokeObjectURL(url),30000);
}
function allowAWGDownload(){
 return window.confirm(uiText("Файл содержит общий ключ AWG. Скачать его на это устройство?"));
}
async function requestAWGProfile(action,button,receive){
 if(button.disabled)return;
 button.disabled=true;
 try{
  const result=await api('/api/awg/'+action,{});
  if(button.isConnected&&session.authenticated)receive(checkedAWGJSON(JSON.stringify(result.profile)));
 }catch(e){if(button.isConnected)toast(e.message,true);}
 finally{button.disabled=false;}
}
function bindAWGForm(info){
 const mode=$('#awg-mode'),input=$('#awg-json'),file=$('#awg-file'),save=$('#awg-save'),form=$('#awg-form'),error=$('#awg-error');
 const submit=$('[type="submit"]',form),draft=$('#awg-draft'),generate=$('#awg-generate');
 const active=info.mode!=='wireguard';
 mode.value=active?'awg':'wireguard';
 function update(){
  const standard=mode.value==='wireguard';
  $('#awg-editor').hidden=standard;
  save.disabled=!input.value.trim();
  submit.disabled=standard?!active:save.disabled;
  $('#awg-guidance').textContent=standard?(active?
   uiText("При переходе на WireGuard профиль AWG будет удалён с роутера. Сначала сохраните его на устройстве."):
   uiText("Сейчас работает WireGuard. Выберите AmneziaWG, чтобы настроить профиль.")):
   uiText("На других устройствах нужен такой же профиль. Проверьте связь после перезапуска и подтвердите её в течение 120 секунд. При отсутствии подтверждения вернётся прежний режим.");
  error.textContent='';
 }
 mode.onchange=update;
 input.oninput=()=>{draft.textContent='';update();};
 update();
 $('#awg-open').onclick=()=>file.click();
 file.onchange=async()=>{
  const f=file.files[0];file.value='';
  if(!f)return;
  try{
   if(f.size>61440)throw Error(uiText("Файл слишком большой"));
   const text=checkedAWGJSON(await f.text());
   if(!form.isConnected||!session.authenticated)return;
   input.value=text;draft.textContent=uiText("Файл загружен");update();
  }catch(e){error.textContent=e.message;input.value='';save.disabled=submit.disabled=true;draft.textContent='';}
 };
 generate.onclick=()=>{
  if(input.value&&!window.confirm(uiText("Заменить введённый профиль новым?")))return;
  void requestAWGProfile('generate',generate,text=>{input.value=text;draft.textContent=uiText("Профиль создан");update();});
 };
 save.onclick=()=>{
  try{if(allowAWGDownload())downloadAWGProfile(input.value);}
  catch(e){error.textContent=e.message;}
 };
 const exp=$('#awg-export');
 if(exp)exp.onclick=()=>{if(allowAWGDownload())void requestAWGProfile('export',exp,downloadAWGProfile);};
 form.onsubmit=async event=>{
  event.preventDefault();
  if(submit.disabled)return;
  const params={mode:mode.value}, original=input.value;
  try{
   if(mode.value==='awg')params.profile=checkedAWGJSON(input.value.trim());
   const editor={snapshot:()=>JSON.stringify([mode.value,input.value])};
   await plan('awg',params,undefined,editor);
   if(pendingPlan?.action==='awg'&&pendingPlan.savedDraft.editor===editor&&form.isConnected){
    // Retain a cancelled edit only while the confirmation dialog is open.
    pendingPlan.savedDraft=null;
    const label=draft.textContent;
    pendingPlan.restoreDraft=()=>{
     if(form.isConnected&&session.authenticated&&!input.value){
      input.value=original;draft.textContent=label;update();
     }
    };
    input.value='';draft.textContent='';update();
   }
  }catch(e){error.textContent=e.message;}
 };
}
async function loadAWG(){
 const root=$('#awg-section');
 if(!root)return;
 const loading=document.createElement('p');loading.className='muted';loading.textContent=uiText("Загрузка…");
 root.replaceChildren(loading);
 let info;
 try{info=await api('/api/awg');}
 catch(e){
  if(loading.isConnected){
   loading.textContent=e.message;
   const retry=document.createElement('button');retry.type='button';retry.textContent=uiText("Проверить ещё раз");retry.onclick=loadAWG;root.append(retry);
  }
  return;
 }
 if(!loading.isConnected||!session.authenticated)return;
 data.client_channel=info.installed?'awg':'';
 data.client_release=info.installed?info.version:'';
 root.innerHTML=info.installed?awgConnection(info):awgSetup(info);
 decorateFields(root);
 const action=(id,fn)=>{const b=$(id,root);if(b)b.onclick=fn;};
 action('#awg-refresh',loadAWG);
 const consent=$('#awg-downgrade',root),install=$('#awg-install',root);
 if(consent){
  consent.removeAttribute('role');
  consent.checked=false;
  consent.onchange=()=>{install.disabled=!consent.checked;};
 }
 action('#awg-install',()=>{
  if(install.disabled||info.install_blocked)return;
  if(!info.downgrade_from)return plan('install_awg');
  if(!consent?.checked)return;
  consent.checked=false;install.disabled=true;
  return plan('install_awg',{downgrade_from:info.downgrade_from,downgrade_to:info.install_version});
 });
 action('#awg-restore',()=>plan('restore_official'));
 action('#check-update',checkUpdate);
 action('#awg-create-file',e=>{if(allowAWGDownload())void requestAWGProfile('generate',e.currentTarget,downloadAWGProfile);});
 if($('#awg-form'))bindAWGForm(info);
 if(info.trial)renderAWGTrial(info.trial);
}
let awgTrialTimer=null;
function renderAWGTrial(trial){
 const root=$('#awg-trial');
 clearInterval(awgTrialTimer);
 if(!trial){
  const wasOpen=!root.hidden;
  root.hidden=true;root.replaceChildren();delete root.dataset.key;
  if(wasOpen&&$('#awg-section'))void loadAWG();
  return;
 }
 const pending=trial.phase==='pending',key=trial.id+'-'+trial.phase;
 if(root.dataset.key!==key){
  root.hidden=false;root.dataset.key=key;
  root.innerHTML=`<strong>${pending?uiText("Проверьте связь с другим устройством и подтвердите сохранение транспорта."):uiText("Не удалось подтвердить возврат прежнего транспорта. Проверьте службу Tailscale и повторите откат.")}</strong>`+
   '<span id="awg-remaining" class="small" aria-live="off"></span><div class="actions"></div>';
  const action=(name,label)=>{
   const b=document.createElement('button');b.type='button';b.textContent=label;b.id='awg-'+name;
   if(name==='confirm')b.className='primary';
   b.onclick=async()=>{
    for(const item of $$('button',root))item.disabled=true;
    try{
     const result=await api('/api/awg/'+name,{id:trial.id});
     if(name==='confirm'){renderAWGTrial(null);toast(panelMessage(result.message));await refresh(false);}
     else await showJob(result.id,null,'awg_rollback');
    }catch(e){toast(e.message,true);for(const item of $$('button',root))item.disabled=false;}
   };
   $('.actions',root).append(b);
  };
  if(pending&&trial.id)action('confirm',uiText("Связь работает, сохранить"));
  if(trial.id)action('rollback',uiText("Вернуть прежний режим"));
 }
 if(pending){
  const until=Date.now()+trial.remaining*1000;
  const tick=()=>{
   const left=Math.max(0,Math.ceil((until-Date.now())/1000));
   $('#awg-remaining').textContent=uiText("До автоматического возврата")+ ' · '+left+' '+uiText("сек.");
   if(!left){clearInterval(awgTrialTimer);for(const b of $$('button',root))b.disabled=true;}
  };
  awgTrialTimer=setInterval(tick,1000);tick();
 }
}

function awgComparison(info){
 if(info?.channel!=='awg'||info.current!==data.client_release||info.status!=='ok'||!/^\d{1,4}(?:\.\d{1,4}){2}$/.test(info.official_latest))return '';
 const title=info.official_newer?uiText("Вышла более новая официальная версия."):uiText("Стабильная версия");
 return `<p class="${info.official_newer?'note warn':'muted small'}">${title} <a href="https://tailscale.com/changelog" target="_blank" rel="noopener noreferrer">Tailscale ${E(info.official_latest)}</a></p>`;
}
function awgUpdateLabel(info){
 return info?.channel==='awg'&&info.current===data.client_release&&info.status==='ok'&&awgTagPattern.test(info.latest)&&info.available&&!info.blocked&&info.current!==info.latest?
  uiText("Обновить Tailscale-AWG"):uiText("Проверить обновления");
}
function showAWGRelease(note,info){
 const comparison=$('#awg-comparison');
 if(comparison)comparison.innerHTML=awgComparison(info);
 $('#check-update').textContent=awgUpdateLabel(info);
 note.innerHTML=awgNotice(info)+' '+awgNotes(info.status&&info.status!=='ok'?data.client_release:info.latest);
}
function clientUpdateCard(){
 const awg=data.client_channel==='awg',current=awg?data.client_release:data.tailscale.version.split('-')[0];
 const description=awg?uiText("Неофициальный канал LiuTangLei для ARM64. Проверка SHA-256 и сохранение профиля AWG."):uiText("Официальный стабильный ARM64-клиент. Проверка SHA256 и сохранение ключей устройства.");
 const info=updateNotices?.client;
 let note=uiText("Кнопка проверит версию и предложит установку, если есть обновление.");
 if(awg){
  if(!awgTagPattern.test(current))note=uiText("Не удалось подтвердить установленную сборку Tailscale-AWG. Замена клиента заблокирована.");
  else if(info?.channel==='awg'&&info.current===current)note=awgNotice(info)+' '+awgNotes(info.status==='ok'?info.latest:current);
  else note+=' '+awgNotes(current);
 }
 return `<section class="surface" id="client-updates">
  <div class="section-heading"><h2>${awg?'Tailscale-AWG':uiText("Клиент Tailscale")}</h2><span class="pill">${E(current||uiText("Не проверен"))}</span></div>
  <p class="muted small">${description}${awg?' '+uiText("Новые сборки AWG становятся доступны после проверки в очередном выпуске панели."):''}</p>
  <div id="update-info" class="note" role="status">${note}</div>
  <div class="actions"><button class="primary" id="check-update" ${awg&&!awgTagPattern.test(current)?'disabled':''}>${awg?awgUpdateLabel(info):uiText("Обновить клиент Tailscale")}</button>${page==='system'?`<a href="#awg">${awg?uiText("Настроить AmneziaWG"):uiText("Необязательный модуль AmneziaWG")}</a>`:''}</div>
 </section>`;
}
function systemView(){
 const p=data.tailscale.prefs;
 return intro(uiText("Клиент и панель"),uiText("Отдельное обновление WebUI и клиента Tailscale. Установка выполняется после подтверждения."))+`
 <div class="split updates-grid">
  ${clientUpdateCard()}
  <section class="surface"><div class="section-heading"><h2 id="panel-update-heading-card">WebUI TailscaleKeen</h2><span class="pill">${E(data.panel_version)}</span></div><p class="muted small">${uiText("Панель из GitHub Releases. Сохранение учётной записи, порта и настроек; откат при ошибке запуска.")}</p><div id="panel-update-info" class="note">${uiText("Кнопка проверит версию и предложит установку, если есть обновление.")}</div><div class="actions"><button class="primary" id="check-panel-update">${uiText("Обновить WebUI TailscaleKeen")}</button></div></section>
 </div><div class="keyline"></div><div class="split"><div class="stack">
 <section class="surface"><h2>${uiText("Дополнительные параметры")}</h2><form id="advanced-form"><label>${uiText("Имя устройства")}<input name="hostname" value="${E(p.Hostname||data.tailscale.self.HostName||'keenetic')}" maxlength="63"></label><label>${uiText("Интеграция firewall")}<select name="netfilter">${['on','nodivert','off'].map(x=>`<option value="${x}" ${x===({0:'off',1:'nodivert',2:'on'}[p.NetfilterMode])?'selected':''}>${x}${x==='nodivert'?` ${uiText("— собственные правила Keenetic")}`:''}</option>`).join('')}</select></label>${check('ssh','Tailscale SSH',uiText("Доступ по правилам SSH вашей сети; это отдельный SSH-сервер Tailscale."),p.RunSSH)}${check('webclient',uiText("Встроенный веб-клиент Tailscale"),uiText("Просмотр сведений на порту 5252 через сеть Tailscale. Управление требует поддержки авторизации сервером."),p.RunWebClient)}<div class="form-actions"><button type="submit">${uiText("Проверить параметры")}</button></div></form></section>
 <section class="surface"><h2>${uiText("Управление панелью")}</h2>${pairs([[uiText("Вход"),E(uiText(data.config.auth_source))],[uiText("Порт"),E(data.config.port)],[uiText("Среда"),E(data.system.architecture)+' / Entware']])}<div class="keyline"></div><h3>${uiText("Полное удаление")}</h3><p class="muted small">${uiText("Удаление панели, клиента, его ключей и интеграции выполняется одной SSH-командой.")}</p><pre class="console">tailscalekeen uninstall --purge</pre><button id="purge-plan">${uiText("Посмотреть список удаления")}</button><pre id="purge-output" hidden></pre></section></div>
 <div class="stack"><section class="surface"><h2>${uiText("Подключение к сети")}</h2><p><a href="#profiles">${uiText("Профили подключения")}</a></p><form id="connect-form"><label>${uiText("Сервер управления")}<input type="url" name="server" value="${E(p.ControlURL||'https://controlplane.tailscale.com')}" required></label><label>${uiText("Имя устройства")}<input name="hostname" value="${E(p.Hostname||data.tailscale.self.HostName||'keenetic')}" required maxlength="63"></label><label>${uiText("Ключ регистрации")} <span class="small">${uiText("необязательно")}</span><input name="auth_key" type="password" autocomplete="off" placeholder="${uiText("Оставьте пустым для входа в браузере")}"></label><p class="muted small">${uiText("Для Headscale укажите URL своего сервера. Ключ передаётся клиенту через защищённый файл и сразу удаляется.")}</p><button type="submit" class="primary">${uiText("Подключить")}</button></form>${authLink()}<div class="keyline"></div><button class="danger" data-action="logout">${uiText("Выйти из сети Tailscale")}</button></section></div></div>`
}
function lanAccessView(){
 const c=data.lan_access||{mode:'off',bridge:'br0',subnets:[]};
 const modes={off:uiText("Выключено"),selected:uiText("По устройствам"),all:uiText("Все устройства выбранных сегментов")};
 return intro(uiText("Доступ устройств"),uiText("Выберите локальные сегменты и настройте доступ к удалённым подсетям."))+
  '<section class="surface lan-access"><form id="lan-access-form">'+
  `<fieldset class="lan-segments" data-lan-scope><legend>${uiText("Сегменты Keenetic")}</legend>`+
  '<div class="lan-segment-grid" data-lan-segments></div><p class="muted small" data-lan-segment-status role="status"></p></fieldset>'+
  '<div class="lan-device-area" data-lan-selected><div class="lan-device-list">'+
  `<h2>${uiText("Кому дать доступ?")}</h2><div data-lan-devices></div>`+
  `<button type="button" class="lan-add-button" data-lan-open>${uiText("+ Добавить из Keenetic")}</button></div>`+
  '<div class="lan-device-editor" data-lan-editor></div></div>'+
  `<div class="note lan-state" data-lan-all><strong>${uiText("Доступ для всех устройств выбранных сегментов")}</strong>`+
  `<p>${uiText("Чтобы выбирать сети отдельно для каждого устройства, переключите режим.")}</p>`+
  `<button type="button" data-lan-enable>${uiText("Выбрать устройства")}</button></div>`+
  `<div class="note lan-state" data-lan-off><strong>${uiText("Правила доступа выключены")}</strong>`+
  `<button type="button" data-lan-enable>${uiText("Настроить доступ")}</button></div>`+
  `<details class="lan-advanced"><summary>${uiText("Дополнительные настройки")}</summary>`+
  `<div class="lan-advanced-grid"><label class="lan-mode">${uiText("Режим доступа")}<select name="mode">`+
  Object.entries(modes).map(([value,label])=>'<option value="'+value+'" '+(c.mode===value?'selected':'')+'>'+label+'</option>').join('')+
  '</select></label></div>'+
  `<label>${uiText("Список удалённых подсетей")} <span data-lan-count></span><textarea name="subnets" spellcheck="false" placeholder="192.168.10.0/24">`+
  E((c.subnets||[]).join('\n'))+'</textarea></label>'+
  `<div class="lan-inline"><p class="muted small">${uiText("По одному IPv4-адресу или подсети в строке. Адрес без маски означает одно устройство (/32). Удаление из списка снимает ограничение для этой подсети.")}</p>`+
  `<button type="button" class="quiet" data-lan-import>${uiText("Добавить сети из Tailscale")}</button></div></details>`+
  `<div class="form-actions lan-footer"><button type="submit" class="primary">${uiText("Проверить и сохранить")}</button></div>`+
  '<dialog class="lan-picker" aria-labelledby="lan-picker-title"><div class="dialog-head">'+
  `<h2 id="lan-picker-title">${uiText("Устройства Keenetic")}</h2><button type="button" class="icon-button" data-lan-close aria-label="${uiText("Закрыть")}">×</button></div>`+
  `<label class="lan-picker-search">${uiText("Поиск по имени или адресу")}<input type="search" name="device_search" placeholder="${uiText("Например, ноутбук")}" autocomplete="off"></label>`+
  '<p class="muted small lan-picker-status" data-lan-picker-status role="status"></p>'+
  '<div class="lan-picker-list" data-lan-picker-list></div>'+
  `<details><summary>${uiText("Ввести IP и MAC вручную")}</summary><label>${uiText("IPv4 устройства")}<input name="manual_ip" placeholder="192.168.1.20" autocomplete="off"></label>`+
  `<label>${uiText("MAC устройства")}<input name="manual_mac" placeholder="00:11:22:33:44:55" autocomplete="off"></label>`+
  `<button type="button" data-lan-manual>${uiText("Добавить вручную")}</button></details></dialog></form></section>`;
}

// The same restriction follows fixed and automatic destinations for this device.
// Keep partially edited values outside the DOM when changing device or source.
const lanDayNames=[uiText("Пн"),uiText("Вт"),uiText("Ср"),uiText("Чт"),uiText("Пт"),uiText("Сб"),uiText("Вс")];
const lanProtocols={all:uiText("Все протоколы"),tcp:'TCP',udp:'UDP',tcpudp:'TCP + UDP',icmp:'ICMP'};
function lanOffset(minutes){
 const two=n=>String(n).padStart(2,'0'), absolute=Math.abs(minutes);
 return (minutes<0?'-':'+')+two(Math.floor(absolute/60))+':'+two(absolute%60);
}
function lanLimitError(limit){
 if(limit.ports){
  const ports=limit.ports.split(',');
  if(ports.length>8||ports.some(part=>{
   if(!/^\d{1,5}(?:-\d{1,5})?$/.test(part))return true;
   const [start,end=start]=part.split('-').map(Number);
   return start<1||start>end||end>65535;
  }))return ['ports',uiText("Укажите до 8 портов или диапазонов от 1 до 65535")];
 }
 const s=limit.schedule;
 if(s&&!s.days)return ['day',uiText("Выберите хотя бы один день недели")];
 if(s&&(!s.start||!s.end||s.start===s.end))
  return [s.start?'end':'start',uiText("Укажите разное время начала и окончания в формате ЧЧ:ММ")];
}
function lanLimitSummary(limit){
 if(!limit)return uiText("Без ограничений");
 const s=limit.schedule;
 const parts=[lanProtocols[limit.protocol]];
 if(limit.ports)parts.push(limit.ports);
 if(s){
  const days=s.days==='1234567'?uiText("Ежедневно"):[...s.days].map(day=>lanDayNames[Number(day)-1]).join(' ');
  parts.push(days+' '+s.start+'–'+s.end+' UTC'+s.offset);
 }
 return parts.join(' · ');
}
function lanLimitView(limit,open){
 const protocol=limit?.protocol||'all';
 const localOffset=lanOffset(Math.max(-720,Math.min(840,Math.round(-new Date().getTimezoneOffset()/15)*15)));
 const s=limit?.schedule||{days:'1234567',start:'09:00',end:'18:00',offset:localOffset};
 const offsets=Array.from({length:105},(_,i)=>lanOffset(-720+i*15));
 return `<details class="lan-limits" ${open?'open':''}>
  <summary>${uiText("Протокол, порты и расписание")}<span data-limit-summary>${E(lanLimitSummary(limit))}</span></summary>
  <div class="lan-limit-fields">
   <label>${uiText("Протокол")}<select data-limit-protocol>${Object.entries(lanProtocols).map(([v,text])=>`<option value="${v}" ${v===protocol?'selected':''}>${E(text)}</option>`).join('')}</select></label>
   <label>${uiText("Порты назначения")}<input type="text" data-limit-ports value="${E(limit?.ports)}" placeholder="${uiText("Все порты")}" autocomplete="off" spellcheck="false">
    <span>${uiText("До 8 портов или диапазонов, например 80,443,8000-8100. Оставьте пустым для всех портов.")}</span></label>
  </div>
  <label class="lan-combine"><input type="checkbox" data-limit-scheduled ${limit?.schedule?'checked':''}>${uiText("Доступ по расписанию")}</label>
  <div data-limit-schedule>
   <div role="group" aria-label="${uiText("Дни недели")}" class="lan-limit-days">
    ${lanDayNames.map((day,i)=>`<button type="button" data-limit-day="${i+1}" aria-pressed="${s.days.includes(String(i+1))}">${day}</button>`).join('')}
   </div>
   <div class="lan-limit-fields">
    <label>${uiText("Начало")}<input type="time" data-limit-start value="${E(s.start)}"></label>
    <label>${uiText("Окончание")}<input type="time" data-limit-end value="${E(s.end)}"></label>
    <label>${uiText("Смещение UTC")}<select data-limit-offset>${offsets.map(v=>`<option value="${v}" ${v===s.offset?'selected':''}>UTC${v}</option>`).join('')}</select></label>
   </div>
   <p class="muted" data-limit-overnight>${uiText("День недели задаёт начало доступа. Окончание придётся на следующий день.")}</p>
   <p class="muted">${uiText("Смещение UTC фиксированное. Для расписания на роутере нужен модуль xt_time.")}</p>
  </div>
  <p class="lan-limit-error" role="alert" id="lan-limit-error"></p>
  <p class="muted">${uiText("После подтверждения правило действует для всех разрешённых этому устройству подсетей, включая новые. Только IPv4 через Tailscale.")}</p>
  <button type="button" class="quiet" data-limit-reset>${uiText("Снять ограничения")}</button>
 </details>`;
}
function bindLanAccess(){
 lanDraft=null;
 const form=$('#lan-access-form');
 if(!form)return;
 const state=data.lan_access||{mode:'off',bridge:'br0',devices:[],subnets:[]};
 const revision=data.lan_access_revision;
 const {mode,subnets,manual_ip:manualIp,manual_mac:manualMac,device_search:search}=form.elements;
 const devices=$('[data-lan-devices]',form), editor=$('[data-lan-editor]',form);
 const picker=$('.lan-picker',form), pickerList=$('[data-lan-picker-list]',picker), pickerStatus=$('[data-lan-picker-status]',picker);
 const openPicker=$('[data-lan-open]',form);
 const grants=new Map((state.devices||[]).map(device=>[device,new Set(state.grants?.[device]??state.subnets)]));
 const peerGrants=new Map((state.devices||[]).map(device=>[device,new Set(state.peer_grants?.[device]||[])]));
 const xkeenSupported=data.xkeen_lan===true;
 // Missing = follow the existing access mode, empty = no automatic public routes.
 const xkeenSources=new Map(Object.entries(xkeenSupported?state.xkeen_sources||{}:{}));
 const deviceModes=new Map((state.devices||[]).map(device=>[device,state.device_modes?.[device]||
  (peerGrants.get(device).size?(grants.get(device).size?'mixed':'peers'):'manual')]));
 const modeLabels={all:uiText("Все подсети Tailscale"),peers:uiText("Выбранные устройства Tailscale"),
  manual:uiText("Подсети вручную"),deny:uiText("Запретить доступ")};
 // Match the editor's key order for stable snapshots even when the API sorts keys.
 const expandedLimits=new Set(),limits=new Map();
 for(const [device,{protocol,ports,schedule}] of Object.entries(state.limits||{})){
  const limit={protocol,ports};
  if(schedule){
   const {days,start,end,offset}=schedule;
   limit.schedule={days,start,end,offset};
  }
  limits.set(device,limit);
 }
 const hasPeers=device=>['peers','mixed'].includes(deviceModes.get(device));
 const hasManual=device=>['manual','mixed'].includes(deviceModes.get(device));
 const bridges=new Set(state.bridges||[state.bridge]);
 const deviceBridges=new Map((state.devices||[]).map(device=>[device,state.device_bridges?.[device]||state.bridge]));
 const segmentList=$('[data-lan-segments]',form), segmentStatus=$('[data-lan-segment-status]',form);
 const segments=new Map();
 let segmentLoadFailed=false;
 const nearby=new Map();
 const sources=new Map();
 const peers=new Map();
 for(const peer of data.tailscale.peers){
  if(peer.ID)peers.set(String(peer.ID),peer);
  for(const route of peer.PrimaryRoutes||[]){if(peer.HostName)sources.set(route,peer.HostName);}
 }
 let deviceQuery=null, deviceRequest=null, loading=false, loadFailed=false;
 let active=grants.keys().next().value;
 const routes=()=>[...new Set(subnets.value.split(/\r?\n/).map(value=>value.trim()).filter(Boolean))];
 const name=device=>nearby.get(device)?.name||device.split(' ')[0];
 const segmentName=id=>segments.get(id)?.name||id;
 const visibleDevices=()=>[...grants.keys()].filter(device=>bridges.has(deviceBridges.get(device)));
 const peerName=id=>{
  const p=peers.get(id);
  return p?[p.HostName,address(p)].filter(Boolean).join(' · '):uiText("Узел недоступен")+' · '+id;
 };

 function removeDevice(){
  const last=grants.size===1&&state.mode!=='off';
  if(last&&!window.confirm(uiText("Удалить последнее правило? После применения панель снимет ограничения доступа для всех устройств. Другие правила роутера останутся в силе.")))return;
  grants.delete(active);
  peerGrants.delete(active);
  xkeenSources.delete(active);
  deviceModes.delete(active);
  limits.delete(active);
  expandedLimits.delete(active);
  deviceBridges.delete(active);
  active=visibleDevices()[0];
  if(last)mode.value='off';
  render();
  (last?$('[type="submit"]',form):$('[aria-pressed="true"]',devices)||openPicker).focus();
 }

 function peerDetails(id){
  const saved=state.peer_grants?.[active]?.includes(id);
  const routes=saved?(data.lan_access?.peer_routes?.[id]||[]):[];
  const detail=!saved?uiText("Подсети будут проверены перед применением."):
   routes.length?routes.join(' · '):uiText("Нет активных подсетей");
  return `<strong>${E(peerName(id))}</strong> <span class="muted small">${goodBadge(peers.get(id)?.Online)}</span><small>${E(detail)}</small>`;
 }

 function peerOptions(){
  return [...peers].filter(([id])=>!peerGrants.get(active).has(id)).map(([id,p])=>
   `<option value="${E(id)}">${E(peerName(id))}${p.Online?'':' · '+uiText("Не в сети")}</option>`).join('');
 }

 function xkeenOptions(){
  const selected=xkeenSources.get(active);
  const options=[['inherit',uiText("Как в режиме доступа")],['none',uiText("Не принимать")]];
  const ids=new Set(peers.keys());
  if(selected)ids.add(selected);
  for(const id of ids){
   const suffix=peers.has(id)&&!peers.get(id).Online?' · '+uiText("Не в сети"):'';
   options.push(['peer:'+id,peerName(id)+suffix]);
  }
  const current=selected===undefined?'inherit':selected?'peer:'+selected:'none';
  return options.map(([value,label])=>`<option value="${E(value)}" ${value===current?'selected':''}>${E(label)}</option>`).join('');
 }
 function xkeenDetail(){
  const id=xkeenSources.get(active);
  if(id===undefined)return uiText("Автоматический приём внешних адресов зависит от режима доступа.");
  if(!id)return uiText("Это устройство не будет автоматически получать внешние адреса.");
  if(state.xkeen_sources?.[active]!==id)return uiText("Подсети будут проверены перед применением.");
  const routes=data.lan_access?.peer_routes?.['@'+id]||[];
  return routes.length?routes.join(' · '):uiText("Нет активных подсетей");
 }
 function xkeenField(){
  return `<section class="lan-xkeen">
   <label class="lan-access-mode">${uiText("Принимать маршруты XKeen")}
    <select data-lan-xkeen aria-describedby="lan-xkeen-help lan-xkeen-detail">${xkeenOptions()}</select>
   </label>
   <p class="muted small" id="lan-xkeen-help">${uiText("Только выбранный узел будет передавать внешние IPv4 /24–/32. Учитываются все его публичные маршруты, включая новые. Частные подсети, ручные разрешения и Exit Node сохраняются.")}</p>
   <p class="small" role="status" id="lan-xkeen-detail">${E(xkeenDetail())}</p>
  </section>`;
 }
 function selectXkeen(event){
  const value=event.currentTarget.value;
  if(value==='inherit')xkeenSources.delete(active);
  else xkeenSources.set(active,value==='none'?'':value.slice(5));
  // A new client without LAN grants starts in peer mode. An explicit
  // public source is a complete rule and needs no implicit subnet source.
  if(xkeenSources.has(active)&&hasPeers(active)&&!peerGrants.get(active).size){
   deviceModes.set(active,'manual');
  }
  render();
  $('[data-lan-xkeen]',editor).focus();
 }

 function peerRows(){
  const selected=peerGrants.get(active);
  const rows=[...selected].map(id=>
   `<div class="lan-peer"><div data-lan-peer-info="${E(id)}">${peerDetails(id)}</div>`+
   `<button type="button" class="quiet" data-lan-peer-remove="${E(id)}" aria-label="${E(uiText("Убрать источник")+' '+peerName(id))}">${uiText("Убрать")}</button></div>`).join('');
  const choices=peerOptions();
  return `<section class="lan-peer-section"><h3>${uiText("Подсети от устройств Tailscale")}</h3>`+
   `<p class="muted small">${xkeenSources.has(active)?uiText("Ниже показаны все подсети источников до фильтрации внешних адресов. Доступ уточняется при проверке изменений."):uiText("Клиент получит доступ к текущим и новым IPv4-подсетям выбранных устройств. Выход в интернет останется прежним.")}</p>`+
   `<div data-lan-peer-rows>${rows}</div>`+
   `<div class="lan-peer-picker" ${choices?'':'hidden'}><select data-lan-peer aria-label="${uiText("Источник подсетей")}"><option value="">${uiText("Выберите устройство Tailscale")}</option>${choices}</select>`+
   `<button type="button" data-lan-peer-add disabled>${uiText("Добавить")}</button></div>`+
   `<p class="muted small" data-lan-peer-empty ${choices||rows?'hidden':''}>${uiText("Нет доступных устройств Tailscale")}</p></section>`;
 }

 function bindPeers(){
  const select=$('[data-lan-peer]',editor), add=$('[data-lan-peer-add]',editor);
  const focusPeer=()=>($('.lan-peer-picker:not([hidden]) select',editor)||$('[data-lan-peer-remove]',editor)||$('[data-lan-remove]',editor)).focus();
  select.onchange=()=>{add.disabled=!select.value;};
  add.onclick=()=>{
   if(!peers.has(select.value))return;
   peerGrants.get(active).add(select.value);
   render();
   focusPeer();
  };
  $$('[data-lan-peer-remove]',editor).forEach(button=>button.onclick=()=>{
   if(peerGrants.get(active).size===1&&!routes().length&&grants.size===1&&state.mode==='selected'&&!xkeenSources.has(active)){
    removeDevice();
    return;
   }
   peerGrants.get(active).delete(button.dataset.lanPeerRemove);
   if(!peerGrants.get(active).size&&(deviceModes.get(active)==='mixed'||xkeenSources.has(active)))deviceModes.set(active,'manual');
   render();
   focusPeer();
  });
 }

 function renderSegments(){
  const ids=[...new Set([...segments.keys(),...bridges])].sort();
  segmentList.innerHTML=ids.map(id=>'<label class="lan-route-option"><input type="checkbox" value="'+E(id)+'" '+
   (bridges.has(id)?'checked':'')+'><span class="lan-route-name"><strong>'+E(segmentName(id))+'</strong><small>'+
   E([id,...(segments.get(id)?.networks||[])].join(' · '))+'</small></span></label>').join('');
  $$('input',segmentList).forEach(box=>box.onchange=()=>{
   if(box.checked)bridges.add(box.value);else bridges.delete(box.value);
   if(!visibleDevices().includes(active))active=visibleDevices()[0];
   render();
   if(mode.value==='selected')loadDevices();
  });
 }

 async function loadSegments(){
  try{
   const found=await api('/api/lan-segments');
   if(!form.isConnected)return;
   for(const segment of found)segments.set(segment.id,segment);
  }catch(e){segmentLoadFailed=true;}
  if(form.isConnected){
   const focused=segmentList.contains(document.activeElement)?document.activeElement.value:null;
   renderSegments();
   if(focused)$$('input',segmentList).find(box=>box.value===focused)?.focus();
   updateInventory();
   if(segmentLoadFailed)segmentStatus.textContent=uiText("Не удалось загрузить список сегментов. Обновите страницу.");
  }
 }

 function automaticDetail(){
  if(state.device_modes?.[active]!=='all')return uiText("Подсети будут проверены перед применением.");
  const live=data.lan_access?.peer_routes?.['*']||[];
  return live.length?live.join(' · '):uiText("Нет активных подсетей");
 }

 function bindLimits(device){
  const box=$('.lan-limits',editor);
  const field=id=>$('[data-limit-'+id+']',box);
  const protocol=field('protocol'),ports=field('ports'),scheduled=field('scheduled');
  const days=$$('[data-limit-day]',box);
  box.ontoggle=()=>{
   if(!box.isConnected)return;
   if(box.open)expandedLimits.add(device);else expandedLimits.delete(device);
  };
  function update(){
   const supportsPorts=['tcp','udp','tcpudp'].includes(protocol.value);
   ports.parentElement.hidden=!supportsPorts;
   field('schedule').hidden=!scheduled.checked;
   field('start').disabled=field('end').disabled=!scheduled.checked;
   const limit={protocol:protocol.value,ports:supportsPorts?ports.value.trim().replace(/\s*([,-])\s*/g,'$1'):''};
   if(scheduled.checked){
    const checked=days.filter(button=>button.getAttribute('aria-pressed')==='true');
    const start=field('start').value,end=field('end').value;
    limit.schedule={days:checked.map(button=>button.dataset.limitDay).join(''),start,end,offset:field('offset').value};
    field('overnight').hidden=!end||end>=start;
   }
   const had=limits.has(device);
   if(limit.protocol==='all'&&!limit.schedule)limits.delete(device);else limits.set(device,limit);
   if(had!==limits.has(device))renderDevices();
   field('summary').textContent=lanLimitSummary(limits.get(device));
   field('reset').hidden=!limits.has(device);
   const error=lanLimitError(limit);
   const alert=$('#lan-limit-error',box);
   alert.textContent=error?.[1]||'';
   for(const node of $$('[aria-invalid]',box)){
    node.removeAttribute('aria-invalid');
    node.removeAttribute('aria-describedby');
   }
   if(error){
    const node=field(error[0]);
    node.setAttribute('aria-invalid','true');
    node.setAttribute('aria-describedby',alert.id);
   }
  }
  for(const button of days)button.onclick=()=>{
   button.setAttribute('aria-pressed',String(button.getAttribute('aria-pressed')!=='true'));
   update();
  };
  field('reset').onclick=()=>{
   limits.delete(device);
   expandedLimits.add(device);
   render();
   $('.lan-limits summary',editor).focus();
  };
  box.oninput=update;
  box.onchange=update;
  update();
 }

 function renderEditor(){
  if(!active){
   editor.innerHTML=`<div class="lan-empty"><h2>${uiText("Куда разрешить доступ?")}</h2><p class="muted">${uiText("Сначала добавьте устройство из Keenetic.")}</p></div>`;
   return;
  }
  const available=routes(), current=grants.get(active), access=deviceModes.get(active);
  const selectedMode=access==='mixed'?'peers':access;
  const markup=available.map(route=>'<label class="lan-route-option"><input type="checkbox" data-lan-fixed value="'+E(route)+'" '+
   (current.has(route)?'checked':'')+'><span class="lan-route-name">'+
   (sources.has(route)?'<strong>'+E(sources.get(route))+'</strong>':'')+'<code>'+E(route)+'</code></span></label>').join('');
  editor.innerHTML=`<div class="lan-editor-head"><div><h2>${uiText("Куда разрешить доступ?")}</h2><p class="muted small">${uiText("Устройство")} <strong data-lan-editor-name>`+E(name(active))+'</strong></p></div>'+
   `<button type="button" class="quiet" data-lan-remove>${uiText("Удалить правило")}</button></div>`+
   `<label class="lan-access-mode">${uiText("Доступ этого устройства")}<select data-lan-mode>`+
   Object.entries(modeLabels).map(([value,label])=>`<option value="${value}" ${selectedMode===value?'selected':''}>${E(label)}</option>`).join('')+
   '</select></label>'+
   (access!=='deny'&&xkeenSupported?xkeenField():'')+
   (access==='deny'?'':lanLimitView(limits.get(active),expandedLimits.has(active)))+
   (access==='all'?`<section class="lan-mode-info"><p>${xkeenSources.has(active)?uiText("Ниже показаны все подсети источников до фильтрации внешних адресов. Доступ уточняется при проверке изменений."):uiText("Все подходящие IPv4-подсети этой сети Tailscale, включая новые. Локальные сети и маршрут выхода в интернет исключены.")}</p>`+
    `<strong>${uiText("Активные подсети")}</strong><p class="muted small" data-lan-automatic>${E(automaticDetail())}</p></section>`:'')+
   (access==='deny'?`<p class="lan-mode-info">${uiText("Роутер заблокирует IPv4-трафик этого устройства через Tailscale, включая Exit Node. Обычный выход через WAN сохранится.")}</p>`:'')+
   (hasPeers(active)?peerRows()+
    `<label class="lan-combine"><input type="checkbox" data-lan-combine ${access==='mixed'?'checked':''}>${uiText("Дополнительно разрешить подсети вручную")}</label>`:'')+
   (hasManual(active)?
   `<div class="lan-inline lan-fixed-head"><h3>${uiText("Подсети вручную")} <small class="muted" data-lan-chosen role="status"></small></h3><div class="actions" ${markup?'':'hidden'}>`+
   `<button type="button" data-lan-select>${uiText("Разрешить все")}</button><button type="button" data-lan-clear>${uiText("Снять все отметки")}</button></div></div>`+
   (markup?'<div class="lan-route-grid">'+markup+'</div>':`<button type="button" class="quiet" data-lan-setup-fixed>${uiText("Добавить подсети вручную")}</button>`):'');
  $('[data-lan-remove]',editor).onclick=removeDevice;
  const choose=$('[data-lan-mode]',editor);
  choose.onchange=()=>{
   deviceModes.set(active,choose.value);
   if(choose.value==='deny'){
    limits.delete(active);
    expandedLimits.delete(active);
   }
   render();
   $('[data-lan-mode]',editor).focus();
  };
  if(access!=='deny')bindLimits(active);
  if(access!=='deny'&&xkeenSupported)$('[data-lan-xkeen]',editor).onchange=selectXkeen;
  if(hasPeers(active)){
   bindPeers();
   const combine=$('[data-lan-combine]',editor);
   combine.onchange=()=>{
    deviceModes.set(active,combine.checked?'mixed':'peers');
    render();
    $('[data-lan-combine]',editor).focus();
   };
  }
  if(!hasManual(active))return;
  const setup=$('[data-lan-setup-fixed]',editor);
  if(setup)setup.onclick=()=>{$('.lan-advanced',form).open=true;subnets.focus();};
  const counter=$('[data-lan-chosen]',editor);
  function updateCount(){
   counter.textContent=available.length?available.filter(route=>current.has(route)).length+` ${uiText("из")} `+available.length:'';
  }
  updateCount();
  $('[data-lan-select]',editor).onclick=()=>{grants.set(active,new Set(available));render();$('[data-lan-select]',editor).focus();};
  $('[data-lan-clear]',editor).onclick=()=>{grants.set(active,new Set());render();$('[data-lan-clear]',editor).focus();};
  $$('[data-lan-fixed]',editor).forEach(box=>box.onchange=()=>{
   if(box.checked)current.add(box.value);else current.delete(box.value);
   updateCount();
   renderDevices();
  });
 }

 function renderDevices(){
  const available=routes();
  const visible=visibleDevices();
  devices.innerHTML=visible.map((device,index)=>
   '<button type="button" class="lan-device" aria-pressed="'+(device===active)+'" data-lan-index="'+index+'">'+
   '<span><strong>'+E(name(device))+'</strong><small>'+E(device.split(' ')[0]+' · '+segmentName(deviceBridges.get(device)))+'</small></span>'+
   '<span class="lan-device-count">'+(hasManual(device)?available.filter(route=>grants.get(device).has(route)).length+` ${uiText("из")} `+available.length:'')+
   (hasPeers(device)?`<small>${uiText("Источники")} · ${peerGrants.get(device).size}</small>`:'')+
   (deviceModes.get(device)==='all'?`<small>${uiText("Все сети")}</small>`:'')+
   (deviceModes.get(device)!=='deny'&&xkeenSources.get(device)?'<small>XKeen</small>':'')+
   (deviceModes.get(device)!=='deny'&&limits.has(device)?`<small>${uiText("Ограничения")}</small>`:'')+
   (deviceModes.get(device)==='deny'?uiText("Запрещено"):'')+'</span></button>').join('');
  $$('[data-lan-index]',devices).forEach(button=>button.onclick=()=>{
   active=visible[Number(button.dataset.lanIndex)];
   render();
   $('[aria-pressed="true"]',devices)?.focus();
  });
 }

 function renderPicker(){
  if(!picker.open)return;
  const focused=document.activeElement?.dataset.lanDevice;
  const query=search.value.trim().toLowerCase();
  const choices=[...nearby].filter(([,entry])=>bridges.has(entry.bridge)&&
   [entry.name,entry.ip,entry.mac,segmentName(entry.bridge)].some(value=>value.toLowerCase().includes(query)));
  if(!choices.length){
   const message=loading?uiText("Загружаем устройства…"):loadFailed?uiText("Не удалось загрузить. Закройте окно и откройте его снова."):
    query?uiText("Совпадений нет. Попробуйте другое имя или адрес."):uiText("Подключите устройство к Keenetic или введите его IP и MAC вручную.");
   pickerStatus.textContent=message;
   pickerList.innerHTML='';
   if(focused)search.focus();
   return;
  }
  pickerStatus.textContent=`${uiText("Найдено устройств:")} `+choices.length;
  pickerList.innerHTML=choices.map(([device,entry],index)=>
   '<button type="button" class="lan-picker-device" data-lan-choice="'+index+'" data-lan-device="'+E(device)+'"><span><strong>'+E(entry.name)+'</strong>'+
   '<small>'+E(entry.ip+' · '+entry.mac)+'</small><small>'+E(segmentName(entry.bridge))+'</small></span><span class="lan-picker-action">'+
   (grants.has(device)?uiText("Открыть"):uiText("Выбрать"))+'</span></button>').join('');
  $$('[data-lan-choice]',pickerList).forEach(button=>button.onclick=()=>{
   picker.close('selected');
   const [device,entry]=choices[Number(button.dataset.lanChoice)];
   add(device,entry.bridge);
  });
  if(focused)($$('[data-lan-choice]',pickerList).find(button=>button.dataset.lanDevice===focused)||search).focus();
 }

 function updateInventory(){
  if(mode.value==='selected'){
   const focused=devices.contains(document.activeElement);
   renderDevices();
   if(focused)$('[aria-pressed="true"]',devices)?.focus();
   const label=$('[data-lan-editor-name]',editor);
   if(label&&active)label.textContent=name(active);
  }
  renderPicker();
 }

 function render(){
  const enabled=mode.value!=='off', selected=mode.value==='selected';
  $('[data-lan-scope]',form).hidden=!enabled;
  $('[data-lan-off]',form).hidden=enabled;
  $('[data-lan-selected]',form).hidden=!selected;
  $('[data-lan-all]',form).hidden=mode.value!=='all';
  $('[data-lan-count]',form).textContent=String(routes().length);
  $('.lan-footer',form).hidden=!enabled&&state.mode==='off';
  const excluded=grants.size-visibleDevices().length;
  segmentStatus.textContent=segmentLoadFailed?uiText("Не удалось загрузить список сегментов. Обновите страницу."):
   !bridges.size?uiText("Выберите хотя бы один сегмент."):
   selected&&excluded?uiText("Правила для устройств снятых сегментов будут удалены при сохранении."):'';
  openPicker.disabled=!bridges.size;
  $('[type="submit"]',form).disabled=enabled&&!bridges.size;
  if(selected){renderDevices();renderEditor();}else editor.replaceChildren();
  renderPicker();
 }

 async function loadDevices(){
  const params=new URLSearchParams();
  for(const bridge of bridges)params.append('bridge',bridge);
  const query=params.toString();
  if(deviceRequest&&deviceQuery===query)return;
  deviceQuery=query;
  if(!bridges.size){deviceRequest=null;nearby.clear();loading=false;updateInventory();return;}
  loading=true;
  loadFailed=false;
  renderPicker();
  const request=api('/api/lan-devices?'+query);
  deviceRequest=request;
  try{
   const found=await request;
   if(request!==deviceRequest||!form.isConnected)return;
   nearby.clear();
   for(const entry of found)nearby.set(entry.ip+' '+entry.mac,entry);
  }catch(e){if(request===deviceRequest)loadFailed=true;}
  finally{
   if(request===deviceRequest&&form.isConnected){deviceRequest=null;loading=false;updateInventory();}
  }
 }

 function add(device,bridge){
  if(!device)return;
  if(grants.size>=16&&!grants.has(device)){toast(uiText("Можно добавить до 16 устройств."),true);return;}
  if(!grants.has(device))grants.set(device,new Set());
  if(!peerGrants.has(device))peerGrants.set(device,new Set());
  if(!deviceModes.has(device))deviceModes.set(device,routes().length?'manual':'peers');
  deviceBridges.set(device,bridge);
  active=device;
  render();
  $('[aria-pressed="true"]',devices)?.focus();
 }

 openPicker.onclick=()=>{
  search.value='';
  picker.returnValue='';
  picker.showModal();
  search.focus();
  renderPicker();
  loadDevices();
 };
 $('[data-lan-close]',form).onclick=()=>picker.close();
 picker.onkeydown=event=>{
  if(event.key==='Escape'){event.preventDefault();picker.close();}
 };
 picker.addEventListener('close',()=>{if(picker.returnValue!=='selected')openPicker.focus();});
 search.oninput=renderPicker;
 $$('[data-lan-enable]',form).forEach(button=>button.onclick=()=>{
  mode.value='selected';
  render();
  $('[data-lan-open]',form).focus();
  loadDevices();
 });
 $('[data-lan-manual]',form).onclick=()=>{
  const ip=manualIp.value.trim(), mac=manualMac.value.trim().toLowerCase().replace(/-/g,':');
  if(!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)||ip.split('.').some(part=>Number(part)>255)||
     !/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)){
   toast(uiText("Введите IPv4 и MAC устройства."),true);
   return;
  }
  const ipNumber=address=>address.split('.').reduce((number,part)=>(number*256)+Number(part),0);
  const bridge=[...bridges].find(id=>segments.get(id)?.networks.some(cidr=>{
   const [network,prefix]=cidr.split('/'), size=2**(32-Number(prefix));
   return Math.floor(ipNumber(ip)/size)===Math.floor(ipNumber(network)/size);
  }))||(bridges.size===1?bridges.values().next().value:null);
  if(!bridge){toast(uiText("IP устройства должен относиться к одному из выбранных сегментов."),true);return;}
  picker.close('selected');
  add(ip+' '+mac,bridge);
  manualIp.value=manualMac.value='';
 };
 const advertised=[...sources.keys()].filter(route=>/^(?:\d{1,3}\.){3}\d{1,3}\/(?:[1-9]|[12]\d|3[0-2])$/.test(route));
 const importButton=$('[data-lan-import]',form);
 importButton.hidden=!advertised.length;
 importButton.onclick=()=>{subnets.value=[...new Set([...routes(),...advertised])].join('\n');render();};
 mode.onchange=()=>{render();if(mode.value==='selected')loadDevices();};
 subnets.onchange=render;
 function paramsForPlan(){
  const available=routes();
  const params={mode:mode.value,bridges:[...bridges].sort(),subnets:available,devices:[]};
  if(mode.value==='selected'){
   params.devices=visibleDevices().sort();
   params.grants=Object.fromEntries(params.devices.map(device=>[device,hasManual(device)?available.filter(route=>grants.get(device).has(route)):[]]));
   params.device_modes=Object.fromEntries(params.devices.map(device=>[device,
    deviceModes.get(device)==='mixed'&&!params.grants[device].length?'peers':deviceModes.get(device)]));
   const restricted=params.devices.filter(device=>deviceModes.get(device)!=='deny'&&limits.has(device));
   if(state.limits||restricted.length)params.limits=Object.fromEntries(restricted.map(device=>[device,limits.get(device)]));
   if(state.peer_grants||params.devices.some(hasPeers)){
    params.peer_grants=Object.fromEntries(params.devices.map(device=>[device,hasPeers(device)?[...peerGrants.get(device)].sort():[]]));
   }
  }else if(state.limits)params.limits={};
  if(xkeenSupported){
   const explicit=params.devices.filter(device=>deviceModes.get(device)!=='deny'&&xkeenSources.has(device));
   if(explicit.length||state.xkeen_sources)params.xkeen_sources=Object.fromEntries(explicit.map(device=>[device,xkeenSources.get(device)]));
  }
  return params;
 }
 const snapshot=()=>JSON.stringify(paramsForPlan());
 const initial=snapshot();
 function refreshPeers(){
  if(!form.isConnected||mode.value!=='selected'||!active||revision!==data.lan_access_revision)return;
  peers.clear();
  for(const peer of data.tailscale.peers)if(peer.ID)peers.set(String(peer.ID),peer);
  // Refresh live prefixes independently of unsaved grants and keyboard focus.
  const automatic=$('[data-lan-automatic]',editor);
  if(automatic)automatic.textContent=automaticDetail();
  const xkeen=$('[data-lan-xkeen]',editor);
  if(xkeen){
   if(xkeen!==document.activeElement)xkeen.innerHTML=xkeenOptions();
   $('#lan-xkeen-detail',editor).textContent=xkeenDetail();
  }
  for(const info of $$('[data-lan-peer-info]',editor)){
   const id=info.dataset.lanPeerInfo;
   info.innerHTML=peerDetails(id);
   info.nextElementSibling.setAttribute('aria-label',uiText("Убрать источник")+' '+peerName(id));
  }
  const select=$('[data-lan-peer]',editor);
  if(!select||select===document.activeElement||select.value)return;
  const choices=peerOptions();
  select.innerHTML=`<option value="">${uiText("Выберите устройство Tailscale")}</option>`+choices;
  select.parentElement.hidden=!choices;
  $('[data-lan-peer-empty]',editor).hidden=!!choices||!!peerGrants.get(active).size;
 }
 function focusSource(device){
  if(mode.value!=='selected'||!visibleDevices().includes(device))return;
  active=device;
  render();
  const field=$('[data-lan-xkeen]',editor)||$('[data-lan-mode]',editor);
  field?.focus({preventScroll:true});
  field?.scrollIntoView({block:'center'});
 }
 lanDraft={snapshot,changed:()=>snapshot()!==initial,refreshPeers,focusSource};
 form.onsubmit=e=>{
  e.preventDefault();
  if(picker.open)return;
  const params=paramsForPlan();
  if(params.mode==='selected'){
   const invalid=Object.keys(params.limits||{}).find(device=>lanLimitError(params.limits[device]));
   if(invalid){
    active=invalid;
    expandedLimits.add(active);
    render();
    $('.lan-limits [aria-invalid]',editor)?.focus();
    return;
   }
   const missing=params.devices.find(device=>(hasPeers(device)&&!peerGrants.get(device).size)||
    (deviceModes.get(device)==='manual'&&!params.subnets.length&&!xkeenSources.has(device)));
   if(missing){
    active=missing;
    render();
    ($('[data-lan-peer]',editor)||$('[data-lan-setup-fixed]',editor))?.focus();
    toast(hasPeers(missing)?uiText("Выберите устройство Tailscale"):uiText("Добавьте источник или укажите подсеть вручную."),true);
    return;
   }
  }
  plan('lan_access',params,revision);
 };
 renderSegments();
 render();
 loadSegments();
 if(mode.value==='selected')loadDevices();
}


// Taildrop uses a binary stream all the way to the destination. Keep the
// browser's File object outside dashboard data and release it after sending.
let dropTransfer=null;
function filesView(){
 return intro(uiText("Файлы"),uiText("Отправляйте файлы через Taildrop и открывайте входящие на роутере."))+
 `<div class="drop-layout">
 <section class="surface drop-inbox" aria-labelledby="drop-title">
  <div class="section-heading"><h2 id="drop-title">${uiText("Входящие")} <span class="pill" id="drop-count" hidden></span></h2>
  <button type="button" id="drop-refresh">${uiText("Обновить")}</button></div>
  <div id="drop-dir" hidden><code dir="ltr"></code><button type="button" class="icon-button" aria-label="${uiText("Скопировать путь")}" title="${uiText("Скопировать путь")}">${icon('copy')}</button></div>
  <div id="drop-list" aria-live="polite">${uiText("Загружаю входящие…")}</div>
  <p class="muted small">${uiText("При скачивании и пересылке оригинал остаётся на роутере.")}</p>
 </section>
 <section class="surface drop-out" aria-labelledby="drop-send-title">
  <h2 id="drop-send-title">${uiText("Отправить файл")}</h2>
  <form id="drop-send">
   <label>${uiText("Получатель")}<select id="drop-target" required disabled></select></label>
   <p id="drop-target-note" class="muted small"></p>
   <input type="file" id="drop-file" hidden>
   <div class="drop-choice"><button type="button" id="drop-pick">${uiText("Выбрать файл")}</button>
    <span id="drop-filename" dir="auto"></span>
    <button type="button" class="icon-button" id="drop-clear" aria-label="${uiText("Снять выбор файла")}" hidden>${icon('close')}</button></div>
   <p class="muted small">${uiText("Один файл до 2 ГиБ с вашего устройства или из входящих. Оставьте страницу открытой до конца передачи.")}</p>
   <div class="form-actions"><button class="primary" type="submit" disabled>${uiText("Отправить")}</button>
    <button type="button" id="drop-cancel" hidden>${uiText("Отменить передачу")}</button></div>
   <progress id="drop-progress" hidden max="100" aria-label="${uiText("Ход передачи")}"></progress>
   <div id="drop-result" role="status"></div>
  </form>
 </section></div>`
}

function bindFiles(){
 const form=$('#drop-send'), select=$('#drop-target'), input=$('#drop-file'), list=$('#drop-list');
 const result=$('#drop-result'), progress=$('#drop-progress'), refresh=$('#drop-refresh');
 let selected=dropTransfer?.file||null, loading=false, limit=2**31;
 if(dropTransfer)select.add(new Option(dropTransfer.targetLabel,dropTransfer.target,true,true));
 const report=(msg,bad=false)=>{result.className=bad?'error':'';result.textContent=msg};
 function sync(){
  const busy=!!dropTransfer;
  select.disabled=busy||loading||select.options.length<2;
  $('#drop-pick').disabled=busy;
  $('#drop-clear').hidden=busy||!selected;
  $('#drop-cancel').hidden=!busy;
  $('#drop-filename').textContent=selected?selected.name+' · '+bytes(selected.size):'';
  $('button[type=submit]',form).disabled=busy||select.disabled||!select.value||!selected||selected.size>limit;
  $$('[data-forward]',list).forEach(b=>b.disabled=busy||loading);
  if(!busy)progress.hidden=true;
 }
 function choose(file){
  if(dropTransfer)return;
  selected=file;
  if(!file?.upload)input.value='';
  report(file&&file.size>limit?uiText("Максимальный размер отправляемого файла — 2 ГиБ."):'',!!file&&file.size>limit);
  sync();
 }
 async function load(){
  if(loading)return;
  loading=refresh.disabled=true;sync();
  const dir=$('#drop-dir'),count=$('#drop-count'),note=$('#drop-target-note');
  try{
   const info=await api('/api/taildrop');
   if(!form.isConnected)return;
   const targets=info.targets||[], files=info.files||[], id=select.value;
   limit=info.limit;
   select.replaceChildren(new Option(uiText("Выберите устройство"),''));
   for(const p of targets)select.add(new Option(p.name+' · '+p.ip,p.id));
   if(dropTransfer&&!targets.some(p=>p.id===dropTransfer.target)){
    const offline=new Option(dropTransfer.targetLabel,dropTransfer.target);
    offline.dataset.offline='true';select.add(offline);
   }
   select.value=dropTransfer?.target||id;
   if(select.selectedIndex<0)select.value='';
   note.textContent=info.targets_error?uiText("Не удалось обновить список получателей."):targets.length?uiText("В списке только ваши устройства в сети с поддержкой Taildrop."):uiText("Нет доступных получателей. Подключите второе устройство к Tailscale.");
   dir.hidden=!info.path;
   $('code',dir).textContent=info.path||'';
   count.hidden=!!info.inbox_error;count.textContent=files.length;
   list.replaceChildren();
   if(info.inbox_error)list.textContent=uiText("Не удалось открыть входящие Taildrop. Проверьте подключение Tailscale.");
   else if(!files.length)list.textContent=uiText("Входящих файлов пока нет.");
   for(const f of files){
    const row=document.createElement('div');row.className='drop-row';
    row.innerHTML=`<div><bdi>${E(f.name)}</bdi><small>${bytes(f.size)}</small></div><div class="actions"><a class="button" download>${uiText("Скачать")}</a><button type="button" data-forward>${uiText("Переслать")}</button></div>`;
    $('a',row).href='/api/taildrop/download?'+new URLSearchParams({name:f.name,size:f.size});
    $('button',row).onclick=()=>{choose(f);form.scrollIntoView({block:'nearest'});if(!select.disabled)select.focus({preventScroll:true})};
    list.append(row);
   }
   if(selected&&!selected.upload&&!dropTransfer&&!files.some(f=>f.name===selected.name&&f.size===selected.size)){
    selected=null;report(uiText("Файл изменился или отсутствует. Обновите входящие."),true);
   }
  }catch(e){
   if(!form.isConnected)return;
   dir.hidden=count.hidden=true;list.textContent=e.message;select.replaceChildren();note.textContent='';
  }finally{loading=refresh.disabled=false;if(form.isConnected)sync()}
 }
 refresh.onclick=load;
 $('#drop-dir button').onclick=async e=>{
  const b=e.currentTarget,text=b.previousElementSibling.textContent;
  try{
   if(window.isSecureContext&&navigator.clipboard?.writeText)await navigator.clipboard.writeText(text);
   else copySelection(text,b.previousElementSibling);
   toast(uiText("Путь скопирован"));
  }catch{toast(uiText("Выделите и скопируйте путь вручную."),true)}
 };
 $('#drop-pick').onclick=()=>input.click();
 input.onchange=()=>{const f=input.files[0];if(f)choose({name:f.name,size:f.size,upload:f})};
 $('#drop-clear').onclick=()=>choose(null);
 $('#drop-cancel').onclick=()=>dropTransfer?.xhr.abort();
 select.onchange=sync;
 function paint(){
  if(!form.isConnected)return;
  sync();
  if(!dropTransfer)return;
  progress.hidden=false;
  if(dropTransfer.percent==null)progress.removeAttribute('value');else progress.value=dropTransfer.percent;
  report(dropTransfer.label);
 }
 function finish(msg,bad){
  if(!bad)choose(null);
  if(select.selectedOptions[0]?.dataset.offline){select.selectedOptions[0].remove();select.value='';}
  sync();report(msg,bad);
 }
 if(dropTransfer){dropTransfer.paint=paint;dropTransfer.finish=finish;paint()}
 form.onsubmit=e=>{
  e.preventDefault();
  if(dropTransfer||!selected||selected.size>limit||!select.value||select.disabled)return;
  const {name,size,upload}=selected;
  const params=new URLSearchParams({name,size,target:select.value});
  const xhr=new XMLHttpRequest();
  const state={xhr,paint,finish,file:selected,target:select.value,targetLabel:select.selectedOptions[0].text,label:uiText("Передаю файл…"),percent:null};
  const done=(msg,bad=true)=>{
   if(dropTransfer!==state)return;
   dropTransfer=null;
   if($('#drop-send'))state.finish(msg,bad);else if(session.authenticated)toast(msg,bad);
  };
  xhr.open('POST','/api/taildrop/'+(upload?'send':'forward')+'?'+params);
  xhr.timeout=30*60*1000;
  xhr.setRequestHeader('X-CSRF-Token',session.csrf);
  xhr.setRequestHeader('Content-Type','application/octet-stream');
  if(upload){
   xhr.upload.onprogress=event=>{
    if(dropTransfer!==state||!event.lengthComputable||!event.total)return;
    state.percent=Math.floor(100*event.loaded/event.total);
    state.label=uiText("Передаю файл…")+' '+state.percent+'%';state.paint();
   };
   xhr.upload.onload=()=>{if(dropTransfer===state){state.percent=null;state.label=uiText("Ожидаю подтверждения получателя…");state.paint()}};
  }
  const failed=uiText("Получатель не подтвердил передачу. Проверьте входящие перед повтором.");
  xhr.responseType='json';
  xhr.onload=()=>{
   if(xhr.status===200&&xhr.response?.ok===true)done(uiText("Файл отправлен.")+' '+name,false);
   else done(panelMessage(xhr.response?.error)||failed);
   if(xhr.status===401&&session.authenticated){session.authenticated=false;void boot()}
  };
  xhr.onerror=xhr.ontimeout=()=>done(failed);
  xhr.onabort=()=>done(uiText("Передача прервана. Проверьте входящие получателя."));
  dropTransfer=state;paint();
  try{xhr.send(upload||null)}catch{done(failed)}
 };
 void load();
}

function systemFooter(){
 return `<footer class="system-footer">
  <span id="last-update">${E(lastUpdateText||uiText("Получение состояния…"))}</span>
  <div class="footer-meta"><span>TailscaleKeen · Entware</span>
   <a href="https://github.com/Zhanchuraev/TailscaleKeen" target="_blank" rel="noopener noreferrer" aria-label="${uiText("TailscaleKeen на GitHub")}">GitHub</a>
  </div>
 </footer>`;
}
const renderers={profiles:networkProfiles.view,monitor:panelMonitor.view,serve:serveView,awg:awgView,overview,exit:exitView,peers:peersView,files:filesView,routes:routesView,xkeen:publicRoutes.xkeenView,routing:routeMap.view,'lan-access':lanAccessView,native:nativeView,diagnostics:()=>diagnosticsView()+clientToolsView(),logs:logsView,backups:backupsView,system:()=>systemView()+panelAccessView()+systemFooter()};
async function render(){if(!data)return;page=location.hash.slice(1)||'overview';if(!pages[page])page='overview';if(page!=='peers')wakePanel.reset();$('#page-title').textContent=pages[page];$$('#nav a').forEach(a=>{a.classList.toggle('active',a.dataset.page===page);if(a.dataset.page===page)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current')});$('#main').className='page-'+page;$('#main').innerHTML=renderers[page]();decorateFields($('#main'));bindView();panelMonitor.mount();if(page==='diagnostics'||page==='exit')bindClientTools();if(page==='serve')void bindServe();bindPanelAccess();bindLanAccess();if(!$('#connection-warning').hidden)showConnection(uiText("Нет ответа"),false);if(page==='files')bindFiles();if(page==='native'){ $('#native-check').onclick=checkNativeConnection; await checkNativeConnection(); }if(page==='exit')loadEgress();if(page==='logs')loadLogs();if(page==='backups')loadBackups();if(page==='system')loadPanelSettings()}
async function refresh(manual=false,completedJob=null){
 if(profileJob||credentialsBusy||!session.authenticated)return;
 if(refreshBusy){
  if(!manual&&!completedJob)return;
  await refreshBusy;
 }
 const origin=$('#main').firstElementChild, owner=session;
 const request=api('/api/dashboard');
 const pending=request.catch(()=>{});
 refreshBusy=pending;
 try{
  const previous=data;
  const dashboard=await request;
  if(owner!==session||!session.authenticated)return;
  const changedNetwork=previous&&networkIdentity(previous)!==networkIdentity(dashboard);
  if(changedNetwork)clearNetworkView();
  data=dashboard;panelMonitor.observe(data);sampleTraffic(data);
  status();
  if(completedJob?.updatedClient||(previous&&(previous.panel_version!==data.panel_version||previous.tailscale.version!==data.tailscale.version||previous.client_channel!==data.client_channel||previous.client_release!==data.client_release))){
   resetUpdateNotices();
   void loadUpdateNotices();
  }else if(page==='overview')void loadUpdateNotices(manual);
  if(changedNetwork||!previous){
   await render();
  }else if(manual){
   if(origin!==$('#main').firstElementChild)return;
   if(hasDrafts()&&!window.confirm(lanDraft?uiText("Загрузить сохранённые правила с роутера и сбросить изменения на экране?"):uiText("Обновить данные и сбросить несохранённые изменения?")))return;
   const restoreFocus=document.activeElement.id==='refresh';
   await render();
   if(restoreFocus&&document.activeElement===document.body)$('#refresh')?.focus({preventScroll:true});
   toast(uiText("Данные обновлены"));
  }else if(completedJob){
   const applied=completedJob.savedDraft;
   applied?.editor?.saved?.(applied.snapshot);
   if(!hasDrafts()||(lanDraft&&applied?.editor===lanDraft&&applied.snapshot===lanDraft.snapshot()))await render();
  }else if(page==='routing'&&previous.tailscale.monitor_epoch!==dashboard.tailscale.monitor_epoch)await render();
  else if(page==='profiles'&&previous.tailscale.backend_state!==dashboard.tailscale.backend_state&&!preparingPlan&&!hasDrafts()&&!$('dialog[open]'))await render();
  else if(['overview','peers'].includes(page)&&!wakePanel.active()&&!preparingPlan&&!$('dialog[open]')&&!$('#main :focus'))await render();
  else if(page==='monitor'||page==='overview')panelMonitor.tick();
  else if(page==='diagnostics'&&!preparingPlan&&!$('dialog[open]'))policyHook.show(data.policy_hook);
  else if(page==='exit')exitFailover.tick();
  else if(page==='lan-access'&&!preparingPlan&&!$('dialog[open]'))lanDraft?.refreshPeers();
 }catch(e){
  if(owner!==session||!session.authenticated)return;
  showUnavailable(e.message);
  // Keep the failure visible once. A scrolled editor may hide the inline notice.
  if(manual&&$('#connection-warning').getBoundingClientRect().bottom<=64)toast(e.message,true);
 }finally{if(refreshBusy===pending)refreshBusy=null;}
}
async function plan(action,params={},revision,editor=null){
 if(preparingPlan||pendingPlan||$('#confirm').open)return;
 const reboot=action==='router_reboot';
 if(reboot&&Date.now()<Number($('#router-reboot').dataset.rebootUntil)){
  toast(uiText("Перезагрузка уже запрошена. Дождитесь восстановления связи с роутером."),true);
  return;
 }
 preparingPlan=true;
 const origin=$('#main').firstElementChild;
 const savedDraft=editor?{editor,snapshot:editor.snapshot()}:
  action==='lan_access'?{editor:lanDraft,snapshot:JSON.stringify(params)}:null;
 try{
  const body={action,params};
  if(revision!==undefined)body.lan_revision=revision;
  const preview=await api('/api/actions/plan',body);
  if(origin!==$('#main').firstElementChild||!session.authenticated||(savedDraft&&savedDraft.snapshot!==savedDraft.editor?.snapshot())){
   await api('/api/actions/cancel',{plan_id:preview.id});
   if(editor&&origin.isConnected)toast(uiText("Настройки изменились. Проверьте их ещё раз."));
   else if(savedDraft?.editor===lanDraft&&lanDraft)toast(uiText("Правила были изменены. Проверьте их ещё раз."));
   return;
  }
  if((action==='device_egress'&&(!preview?.id||preview.changes?.length!==1||preview.changes[0]?.name!==params.mac))||
     (policyHook.handles(action)&&(!preview?.id||preview.action!==action||!preview.message||!preview.changes?.length))||
     (action==='public_routes'&&!publicRoutes.matches(params,preview))||
     (actionEditor(action)===siteRoutes&&!siteRoutes.matches(action,params,editor,preview))){
   if(preview?.id)await api('/api/actions/cancel',{plan_id:preview.id});
   throw Error(uiText("Роутер вернул неполный ответ. Проверьте соединение."));
  }
  $('#confirm-title').textContent=reboot?uiText("Перезагрузить роутер?"):uiText("Проверка изменений");
  $('#confirm-description').textContent=panelMessage(preview.message);
  if(reboot){
   $('#confirm-changes').replaceChildren();
   if(hasDrafts())$('#confirm-description').append(' '+uiText("Несохранённые изменения могут быть потеряны."));
  }else $('#confirm-changes').innerHTML=preview.changes.length?preview.changes.map(c=>`<div class="change-row"><strong>${E(labels[c.name]||panelMessage(c.name))}</strong><span class="before">${E(formatValue(c.before,c.name,action,params))}</span><span class="after">→ ${E(formatValue(c.after,c.name,action,params))}</span></div>`).join(''):`<div class="note">${uiText("Изменений не требуется.")}</div>`;
  $('#confirm-error').textContent='';
  $('#confirm-apply').hidden=false;
  $('#confirm .dialog-actions [value=cancel]').textContent=uiText("Отмена");
  $('#command-details').open=false;
  $('#confirm-commands').textContent=preview.commands.map(x=>Array.isArray(x)?x.join(' '):x).join('\n');
  $('#command-details').hidden=!preview.commands.length;
  $('#confirm-apply').textContent=reboot?uiText("Перезагрузить роутер"):
   ['install_awg','update_awg','restore_official','awg'].includes(action)?uiText("Применить и перезапустить"):preview.changes.length?uiText("Применить"):uiText("Подтвердить проверку");
  if(action==='wake')wakePanel.review(preview.device,params.target);
  if(action==='device_egress')deviceEgress.review(editor.client,params.policy_id);
  pendingPlan={id:preview.id,savedDraft,action};
  if(action==='update_panel')pendingPlan.update={version:preview.version||preview.changes[0].after,transaction:preview.transaction||null};
  $('#confirm').showModal();
  if(reboot)$('#confirm .dialog-actions [value=cancel]').focus();
 }catch(e){
  if(policyHook.handles(action)&&origin.isConnected)void policyHook.recheck();
  if(actionEditor(action)){
   if(!origin.isConnected||!session.authenticated||savedDraft?.snapshot!==editor?.snapshot())return;
   if(action==='public_routes'){
    $('#public-error').textContent=e.message;
    return;
   }
   if(action==='site_route'&&params.operation==='add'&&e.status===400)return editor.reject(e.message);
   void actionEditor(action).load();
  }
  toast(e.message,true)
 }finally{preparingPlan=false;}
}
function formatValue(x,field,action,params){
 if(policyHook.handles(action)&&typeof x==='string')return panelMessage(x);
 if(action==='public_routes'&&field==='Сервисы XKeen'&&Array.isArray(x))x=publicRoutes.serviceLabels(params,x);
 if(action==='lan_access'&&field.startsWith('Маршруты XKeen · ')&&['Как в режиме доступа','Не принимать'].includes(x))return uiText(x);
 if((field==='Резервный выход'||action==='site_route')&&x==='Выкл.')return uiText(x);
 if(action==='egress'&&['XKeen — по правилам роутера','XKeen — весь TCP/UDP через прокси','Как настроено в роутере','Основной провайдер — напрямую'].includes(x))return uiText(x);
 if(typeof x==='string'&&field.startsWith('Ограничения IPv4 · ')){
  return x.replace(/Все протоколы|Без ограничений|Пн|Вт|Ср|Чт|Пт|Сб|Вс/g,word=>panelMessage(word));
 }
 if(typeof x==='string'&&(['Действие','Доступ из LAN','Через Tailscale из остальных сегментов','Exit node прежней сети','Общий профиль AWG'].includes(field)||field.startsWith('Режим доступа · ')))return panelMessage(x);
 if(field==='Подключение Keenetic'&&x==='Отсутствует')return uiText(x);
 return Array.isArray(x)?x.join(', ')||uiText("Нет"):typeof x==='boolean'?x?uiText("Включено"):uiText("Выключено"):x??uiText("Нет")}
// A profile switch can sever the connection to the UI. Retire current
// dashboard requests and data immediately, then follow only the original job.
let profileJob=null;
function changesNetwork(action){
 return ['add_profile','switch_profile','login_profile','connect'].includes(action);
}
function networkIdentity(d){
 return JSON.stringify([d.tailscale.self?.ID,d.tailscale.prefs?.ControlURL]);
}
function clearNetworkView(){
 if(actionEditor(pendingPlan?.action)&&!$('#confirm-apply').disabled)$('#confirm').close();
 deviceEgress.reset();siteRoutes.reset();publicRoutes.reset();
 session={...session};
 data=activeDevice=lanDraft=refreshBusy=null;
 query='';wakePanel.reset();settingsEditors.clear();
 resetTraffic();panelMonitor.reset();serveTab='router';
 $('#device-dialog').close();
 $('#device-form').reset();
 $('#device-form').elements.url.placeholder='';
 $('#device-open').removeAttribute('href');
 $('#device-title').textContent=uiText("Устройство");
 $('#device-addresses').replaceChildren();
 $('#main').textContent=uiText("Загрузка…");
 showConnection(uiText("Подключение"),false);
}
async function showJob(id,savedDraft=null,action=null){
 const job={id,savedDraft,action};
 actionEditor(action)?.start(job);
 if(changesNetwork(action)){
  profileJob=job;
  clearNetworkView();
 }
 if(action==='native_create'){
  nativeJobId=id;
  const create=$('#native-form [type=submit]');if(create)create.disabled=true;
 }
 activeJob=job;
 $('#job-title').textContent=uiText("Выполнение");
 $('#job-state').textContent=uiText("Загрузка…");
 $('#job-state').className='status-badge';
 $('#job-output').textContent='';
 $('#job-result').textContent='';
 if(!$('#job-dialog').open)$('#job-dialog').showModal();
 await pollJob(job);
}
async function pollJob(job){
 const native=job.action==='native_create';
 const reboot=job.action==='router_reboot';
 const hook=policyHook.handles(job.action)&&session.authenticated;
 const manager=actionEditor(job.action),egress=manager?.pending(job);
 const switching=profileJob===job;
 const clientUpdate=['update_client','update_awg','install_awg','awg','awg_rollback','restore_official'].includes(job.action)&&session.authenticated;
 if(job!==activeJob&&!native&&!clientUpdate&&!switching&&!egress&&!hook)return;
 try{
  let j;
  try{
   j=await api('/api/jobs/'+job.id);
   delete job.reconnectUntil;
  }catch(error){
   // A transport change can disconnect this browser. Retry only the
   // read-only job status. Never resubmit the original apply request.
   if((!clientUpdate&&!switching)||!session.authenticated||(error.status&&![502,503,504].includes(error.status)))throw error;
   job.reconnectUntil??=Date.now()+90000;
   if(Date.now()>=job.reconnectUntil)throw error;
   if(job===activeJob&&$('#job-dialog').open){
    $('#job-state').textContent=uiText("Восстанавливаю связь с роутером…");
    $('#job-state').className='status-badge warn';
   }
   setTimeout(()=>pollJob(job),1500);
   return;
  }
  if(egress){
   if(!manager?.pending(job))return;
   if(!['running','done','error','interrupted'].includes(j?.state))throw Error(uiText("Результат пока неизвестен"));
   if(j.state!=='running')manager.finish();
  }
  if(switching){
   if(profileJob!==job)return;
   if(j.state!=='running')profileJob=null;
  }
  if(native&&j.state!=='running'&&nativeJobId===job.id)nativeJobId=null;
  if(job!==activeJob||!$('#job-dialog').open){
   if(egress){
    if(j.state==='running')setTimeout(()=>pollJob(job),1200);
   }else if((switching||hook)&&session.authenticated){
    if(j.state==='running')setTimeout(()=>pollJob(job),1200);
    else await refresh(false,{});
   }else if(native&&session.authenticated){
    if(j.state==='running')setTimeout(()=>pollJob(job),1200);
    else await checkNativeConnection();
   }else if(clientUpdate&&session.authenticated){
    if(j.state==='running')setTimeout(()=>pollJob(job),1200);
    else{resetUpdateNotices();void loadUpdateNotices();if(job.action!=='update_client')void refresh(false,{updatedClient:true});}
   }
   return;
  }
  if(reboot&&!['running','done','error'].includes(j.state))throw Error(uiText("Результат пока неизвестен"));
  $('#job-title').textContent=panelMessage(j.label);
  const awaitingLogin=j.state==='done'&&j.result?.needs_login;
  const stateText=reboot&&j.state==='done'?uiText("Перезагрузка"):
   awaitingLogin?(j.result.needs_approval?uiText("Нужно одобрение"):uiText("Нужен вход")):
   {running:uiText("Выполняется"),done:uiText("Готово"),error:uiText("Ошибка"),interrupted:uiText("Прервано")}[j.state]||j.state;
  if($('#job-state').textContent!==stateText)$('#job-state').textContent=stateText;
  $('#job-state').className='status-badge '+(j.state==='done'&&!awaitingLogin?'good':j.state==='error'?'bad':'warn');
  const hookResult=hook||['Исправить обработчик','Восстановить из копии'].includes(j.label);
  $('#job-output').textContent=(j.log||[]).map(x=>new Date(x.at*1000).toLocaleTimeString(panelLocale)+'  '+(reboot||egress||hookResult?panelMessage(x.text):x.text)).join('\n')||uiText("Подготовка…");
  $('#job-result').textContent=panelMessage(j.error||j.result?.message)||'';
  if(hookResult&&j.state==='done'&&!j.error){
   $('#job-result').textContent=j.result?.state==='repaired'?uiText("Правила обновляются без ожидания Exit Node."):
    j.result?.state==='risk'?uiText("При обновлении правил старый обработчик 95 перезапускает S07 и ждёт Exit Node."):uiText("Результат пока неизвестен");
  }
  if(reboot&&j.state!=='running'){
   // A successful job only confirms dispatch. The router can go offline now.
   activeJob=null;
   return;
  }
  if(job.action==='wake'&&j.state==='done'&&j.result?.target)wakePanel.receipt(j.result.target,j.result.identity);
  if(job.action==='update_awg'&&j.state==='done'&&j.result?.version)$('#job-result').textContent='Tailscale-AWG '+j.result.version;
  if(j.result?.auth_url&&/^https:\/\//.test(j.result.auth_url)){
   const a=document.createElement('a');
   a.href=j.result.auth_url;a.target='_blank';a.rel='noopener noreferrer';
   a.textContent=uiText("Открыть страницу регистрации");
   $('#job-result').append(document.createElement('br'),a);
  }
  if(j.result?.panel_update){
   activeJob=null;
   $('#job-dialog').close();
   if(!panelUpdateTask)rememberUpdate({transaction:j.result.transaction,version:j.result.version,at:Date.now()});
   openUpdateStatus();
  }else if(j.state==='running')setTimeout(()=>pollJob(job),1200);
  else{
   activeJob=null;
   if(j.state==='done'&&j.result?.awg_trial){
    $('#job-dialog').close();
    renderAWGTrial(j.result.awg_trial);
    $('#awg-trial').scrollIntoView({block:'center'});
   }
   if(!egress)await refresh(false,{savedDraft:j.state==='done'?job.savedDraft:null,updatedClient:clientUpdate});
  }
 }catch(e){
  if(manager?.pending(job))manager.finish();
  if(profileJob===job){profileJob=null;void refresh(false,{});}
  if(native&&nativeJobId===job.id){nativeJobId=null;void checkNativeConnection();}
  if(job===activeJob){
   if($('#job-dialog').open){
    if(reboot)$('#job-title').textContent=uiText("Перезагрузка роутера");
    $('#job-state').textContent=reboot||egress?uiText("Результат пока неизвестен"):uiText("Ошибка");
    $('#job-state').className=reboot?'status-badge warn':'status-badge bad';
    $('#job-result').textContent=reboot?uiText("Роутер не подтвердил команду перезагрузки. Проверьте его состояние перед повтором."):e.message;
   }else toast(e.message,true);
   activeJob=null;
  }
 }
}
function fields(form,names){const r={};for(const n of names){const x=form.elements[n];r[n]=x.type==='checkbox'?x.checked:x.value}return r}
// Keep independent settings drafts in this view only. In particular, do not
// serialize password, enrollment or file inputs into a generic form snapshot.
const settingsEditors=new Map();
function hasDrafts(){
 return !!lanDraft?.changed()||[...settingsEditors.values()].some(editor=>editor.changed());
}
function bindSettingsForm(form,names,action='settings',params=values=>values){
 const read=()=>fields(form,names);
 const snapshot=()=>JSON.stringify(read());
 let initial=snapshot();
 const notice=document.createElement('div'), label=document.createElement('span'), undo=document.createElement('button');
 notice.className='draft-actions';
 notice.hidden=true;
 label.textContent=uiText("Изменения не сохранены");
 undo.type='button';undo.className='text-link';undo.textContent=uiText("Отменить изменения");
 notice.append(label,undo);
 form.append(notice);
 const changed=()=>form.isConnected&&initial!==snapshot();
 const paint=()=>{notice.hidden=!changed();};
 const editor={snapshot,changed,saved(value){initial=value;paint();}};
 settingsEditors.set(form.id,editor);
 form.addEventListener('input',paint);
 form.addEventListener('change',paint);
 undo.onclick=()=>{
  for(const [name,value] of Object.entries(JSON.parse(initial))){
   const input=form.elements[name];
   if(input.type==='checkbox')input.checked=value;else input.value=value;
  }
  paint();form.elements[names[0]].focus();
 };
 form.onsubmit=event=>{
  event.preventDefault();
  const values=read();
  const request=form.id==='routes-form'?publicRoutes.manualParams(values,form):params(values);
  if(request)return plan(action,request,undefined,editor);
 };
}
function bindView(){
 const refreshButton=$('#refresh');
 if(refreshButton)refreshButton.onclick=refreshOverview;
 settingsEditors.clear();const root=$('#main');const notices=$('#update-notices',root);if(notices)notices.onclick=onUpdateNoticeClick;$$('[data-copy-address]',root).forEach(b=>b.onclick=()=>copyAddress(b.dataset.copyAddress,b));$$('[data-action]',root).forEach(b=>b.onclick=()=>plan(b.dataset.action));$$('[data-exit]',root).forEach(b=>b.onclick=()=>plan('settings',{exit_node:b.dataset.exit}));$$('[data-diag]',root).forEach(b=>b.onclick=()=>diagnose(b.dataset.diag));$$('[data-ping]',root).forEach(b=>b.onclick=()=>diagnose('ping',b.dataset.ping));$$('[data-job]',root).forEach(b=>b.onclick=()=>showJob(b.dataset.job));$$('[data-device]',root).forEach(b=>b.onclick=()=>openDevice(b.dataset.device));
const forms={'exit-options':['allow_lan'],'advertise-form':['advertise_exit'],'accept-routes-form':['accept_routes'],'route-options':['snat','stateful'],'dns-form':['accept_dns','shields_up'],'advanced-form':['hostname','netfilter','ssh','webclient']};forms['routes-form']=['routes'];
for(const [id,names] of Object.entries(forms)){
 const form=$('#'+id);if(form)bindSettingsForm(form,names);
}
if($('#ping-form'))$('#ping-form').onsubmit=e=>{e.preventDefault();diagnose(e.target.elements.kind.value,e.target.elements.target.value)};
if($('#connect-form'))$('#connect-form').onsubmit=e=>{e.preventDefault();const f=e.target,params=fields(f,['server','hostname','auth_key']);plan('connect',params);f.elements.auth_key.value=''};
if(page==='routes'||page==='xkeen')publicRoutes.bind();
if(page==='peers')wakePanel.bind();
if(page==='exit'){exitFailover.bind();deviceEgress.bind();siteRoutes.bind()}
if($('#peer-search'))$('#peer-search').oninput=e=>{query=e.target.value;const cursor=e.target.selectionStart;$('#main').innerHTML=peersView();bindView();$('#peer-search').focus();$('#peer-search').setSelectionRange(cursor,cursor)};
if($('#load-logs')){$('#load-logs').onclick=loadLogs;$('#log-kind').onchange=loadLogs}
if($('#create-backup'))bindBackups();
if($('#check-health')){$('#check-health').onclick=loadHealth;policyHook.bind()}
if($('#profiles'))networkProfiles.bind();
if($('#routing'))routeMap.bind();
if($('#awg-section'))void loadAWG();
if($('#check-panel-update')){$('#check-panel-update').onclick=checkPanelUpdate;loadPanelUpdateStatus()}
if($('#check-update'))$('#check-update').onclick=checkUpdate;
if($('#purge-plan')){$('#purge-plan').onclick=async()=>{try{const p=await api('/api/uninstall-plan');$('#purge-output').hidden=false;$('#purge-output').textContent=JSON.stringify({...p,scope:uiText(p.scope),server_record:uiText(p.server_record),external_archives:uiText(p.external_archives)},null,2)}catch(e){toast(e.message,true)}}}}
async function diagnose(kind,target=''){try{const j=await api('/api/diagnostics',{kind,target});await showJob(j.id)}catch(e){toast(e.message,true)}}
let logsRequest=0, backupsRequest=0, backupBusy=false;
async function loadLogs(){
 const output=$('#logs-output'), kind=$('#log-kind').value, request=++logsRequest;
 const current=()=>output.isConnected&&request===logsRequest;
 output.setAttribute('aria-busy','true');
 output.textContent=uiText("Загрузка…");
 try{
  const entries=await api('/api/logs?kind='+encodeURIComponent(kind));
  if(current())output.textContent=entries.map(x=>x.name+'\n'+x.text).join('\n\n')||uiText("Записей пока нет.");
 }catch(e){if(current())output.textContent=e.message}
 finally{if(current())output.removeAttribute('aria-busy')}
}
function syncBackupButtons(){
 for(const button of $$('#create-backup,#import-backup,#backup-list button'))button.disabled=backupBusy;
}
async function changeBackups(write,message){
 if(backupBusy)return;
 backupBusy=true;syncBackupButtons();
 try{
  await write();
  if(!session.authenticated)return;
  if(message)toast(message);
  await loadBackups();
 }catch(e){if(session.authenticated)toast(e.message,true)}
 finally{backupBusy=false;syncBackupButtons()}
}
function bindBackups(){
 const input=$('#backup-file');
 syncBackupButtons();
 $('#create-backup').onclick=()=>changeBackups(()=>api('/api/backups',{}),uiText("Настройки сохранены"));
 $('#import-backup').onclick=()=>input.click();
 input.onchange=()=>{
  const file=input.files[0];input.value='';
  if(!file)return;
  void changeBackups(async()=>{
   if(file.size>1024*1024)throw Error(uiText("Файл слишком большой"));
   const backup=JSON.parse(await file.text());
   if(!input.isConnected||!session.authenticated)throw Error(uiText("Импорт отменён."));
   await api('/api/backups/import',{backup});
  },uiText("Копия импортирована. Для применения выберите «Восстановить»."));
 };
}
async function loadBackups(){
 const root=$('#backup-list');
 if(!root)return;
 const request=++backupsRequest;
 const current=()=>root.isConnected&&request===backupsRequest;
 try{
  const list=await api('/api/backups');
  if(!current())return;
  root.innerHTML=list.length?`<table class="table backup-table" role="table"><thead role="rowgroup"><tr role="row"><th role="columnheader" scope="col">${uiText("Создана")}</th><th role="columnheader" scope="col">${uiText("Копия настроек")}</th><th role="columnheader" scope="col">${uiText("Действия")}</th></tr></thead><tbody role="rowgroup">${list.map(b=>`<tr role="row"><td role="cell" class="backup-date">${E(date(b.created_at))}</td><td role="cell" class="backup-name">${E(b.settings.hostname||uiText("Настройки клиента"))}</td><td role="cell" class="backup-actions"><div class="actions"><a href="/api/backups/${E(b.id)}" download>${uiText("Скачать")}</a><button class="text-link" data-restore="${E(b.id)}">${uiText("Восстановить")}</button><button class="text-link" data-delete="${E(b.id)}">${uiText("Удалить")}</button></div></td></tr>`).join('')}</tbody></table>`:`<div class="empty">${uiText("Сохранённых копий пока нет.")}</div>`;$$('[data-restore]',root).forEach(b=>b.onclick=()=>plan('restore',{backup:b.dataset.restore}));
  $$('[data-delete]',root).forEach(b=>b.onclick=()=>{
   if(window.confirm(uiText("Удалить выбранную копию настроек?")))void changeBackups(()=>api('/api/backups/delete',{backup:b.dataset.delete}));
  });
  syncBackupButtons();
 }catch(e){if(current())root.textContent=e.message}
}
async function checkUpdate(){
 const button=$('#check-update'),note=$('#update-info');
 const awg=data.client_channel==='awg';
 button.disabled=true;note.textContent=awg?uiText("Проверяю выпуски Tailscale-AWG на GitHub…"):uiText("Проверяю официальный каталог…");
 try{
  const result=await api('/api/updates');
  if(!note.isConnected)return;
  if(awg!==(result.channel==='awg'))throw Error(uiText("Канал клиента изменился. Обновите страницу."));
  if(awg){
   if((result.status&&result.status!=='ok')||!awgTagPattern.test(result.current)||!awgTagPattern.test(result.latest)||result.current!==data.client_release)throw Error(uiText("Не удалось проверить версию"));
   const info={...result,status:'ok'};
   if(updateNotices)updateNotices.client=info;
   showAWGRelease(note,info);
   if(result.available&&!result.blocked&&result.current!==result.latest)await plan('update_awg');
   return;
  }
  note.textContent=result.available?`${uiText("Доступно обновление или восстановление клиента до")} ${result.latest}.`:`${uiText("Установлен актуальный стабильный клиент")} ${result.current}.`;
  if(result.available)await plan('update_client');
 }catch(e){if(note.isConnected){
  note.textContent=e.message;
  if(awg){
   button.textContent=uiText("Проверить обновления");
   $('#awg-comparison')?.replaceChildren();
  }
  toast(e.message,true);
 }}
 finally{button.disabled=false;}
}
function showLogin(guest=null){
 // Login and first setup both need the fresh guest session. On logout
 // or a failed session load, discard the previous session immediately.
 session=guest||{configured:session.configured,authenticated:false};
 deviceEgress.reset();siteRoutes.reset();publicRoutes.reset();
 clearInterval(awgTrialTimer);
 data=activeDevice=activeJob=pendingPlan=lanDraft=profileJob=null;resetTraffic();panelMonitor.reset();serveTab='router';
 query='';wakePanel.reset();settingsEditors.clear();
 const transfer=dropTransfer;dropTransfer=null;transfer?.xhr.abort();
 for(const dialog of $$('dialog[open]:not(#panel-update-dialog)'))dialog.close();
 $('#device-form').reset();
 $('#device-form').elements.url.placeholder='';
 $('#device-open').removeAttribute('href');
 $('#device-title').textContent=uiText("Устройство");
 for(const id of ['main','toasts','device-addresses','device-error','confirm-changes','confirm-description','confirm-commands','confirm-error','job-output','job-result','awg-trial']){
  $('#'+id).replaceChildren();
 }
 $('#awg-trial').hidden=true;
 $('#connection-warning').hidden=true;
 lastUpdateText='';
 resetUpdateNotices();mobileMenu(false);
 $('#app').hidden=true;$('#login-screen').hidden=false;
}
let booting=null;
function boot(){if(booting)return booting;booting=loadSession().finally(()=>{booting=null});return booting}
async function loadSession(){
 try{
  session=await api('/api/session');
  observeLatestUpdate(session.panel_update,session.version);
  if(session.authenticated){
   $('#login-help').close();
   $('#login-screen').hidden=true;
   $('#app').hidden=false;
   data=await api('/api/dashboard');panelMonitor.observe(data);sampleTraffic(data);
   status();void loadUpdateNotices();
   await render();
   const trial=new URLSearchParams(location.hash.slice(1)).get('port-confirm');
   if(trial)await showPortTrial(trial);
   return;
  }
  showLogin(session);
  const first=!session.configured,f=$('#login-form');
  $('#password-confirm-label').hidden=!first;
  f.elements.password_confirm.required=first;
  f.elements.password.minLength=first?6:0;
  f.elements.password.autocomplete=first?'new-password':'current-password';
  f.elements.username.autocomplete=first?'off':'username';
  if(first){f.reset();f.elements.username.value='';f.elements.password.value='';f.elements.password_confirm.value=''}
  $('#login-title').textContent=first?uiText("Создание учётной записи"):uiText("Вход в веб-конфигуратор");
  $('#login-description').hidden=!first;
  $('#login-form button[type=submit]').textContent=first?uiText("Создать учётную запись"):uiText("Войти");
  $('#login-hint').hidden=!first;
  $('#login-hint').textContent=first?uiText("Задайте логин и дважды введите пароль — от 6 знаков, в том числе только цифры."):'';
  $('#login-recovery').hidden=first;
 }catch(e){showLogin();$('#login-error').textContent=e.message}
}
function initLoginHelp(){
 const dialog=$('#login-help'),copy=$('#login-copy-command'),feedback=$('#login-copy-status');
 const recovery=$('#login-recovery'),support=$('#login-support');
 let revision=0;
 function open(reset){
  revision++;
  $('#login-help-title').textContent=reset?uiText("Сброс пароля панели"):support.textContent;
  $('#login-reset-help').hidden=!reset;
  $('#login-support-help').hidden=reset;
  $('#login-help-version').textContent=session.version?'TailscaleKeen '+session.version:'TailscaleKeen';
  feedback.textContent='';
  dialog.showModal();
 }
 $('#login-guide').href='https://github.com/Zhanchuraev/TailscaleKeen/blob/main/'+(panelLanguage==='ru'?'README.ru.md':'README.md');
 for(const link of $$('.support-links a'))link.insertAdjacentHTML('beforeend',icon(link.protocol==='mailto:'?'mail':'external'));
 recovery.onclick=()=>open(true);
 support.onclick=$('#appearance-support').onclick=()=>open(false);
 $('#login-help-close').innerHTML=icon('close');
 $('#login-help-close').onclick=()=>dialog.close();
 $('span',copy).innerHTML=icon('copy');
 copy.onclick=async()=>{
  const id=++revision,command=$('#login-command'),text=command.textContent;
  const current=()=>dialog.open&&revision===id;
  feedback.textContent='';
  let copied=false;
  if(window.isSecureContext&&navigator.clipboard?.writeText){
   try{await navigator.clipboard.writeText(text);copied=true}catch{}
  }
  if(!current())return;
  if(!copied){
   // The router normally serves HTTP, where the async clipboard API is unavailable.
   try{copySelection(text,command);copied=true}catch{}
  }
  feedback.classList.toggle('error',!copied);
  feedback.textContent=copied?uiText("Команда скопирована"):uiText("Скопируйте команду вручную.");
 };
}
initLoginHelp();
const loginForm=$('#login-form');
function showPassword(show){
 loginForm.elements.password.type=show?'text':'password';
 const button=$('#show-password');
 button.setAttribute('aria-pressed',String(show));
 button.innerHTML=icon(show?'eye':'eyeOff');
 button.title=show?uiText("Скрыть пароль"):uiText("Показать пароль");
}
loginForm.oninput=()=>{
 loginForm.elements.password_confirm.removeAttribute('aria-invalid');
 loginForm.elements.password_confirm.removeAttribute('aria-describedby');
 $('#login-error').textContent='';
};
loginForm.onsubmit=async event=>{
 event.preventDefault();
 const button=loginForm.querySelector('[type=submit]'), error=$('#login-error');
 const {password,password_confirm:confirmation}=loginForm.elements;
 if(button.disabled)return;
 error.textContent='';
 if(!session.csrf){
  // If the guest session is still loading, wait for the form to be
  // ready. Never submit credentials against an unknown session.
  button.disabled=true;
  try{await boot()}finally{button.disabled=false}
  return;
 }
 if(!session.configured&&password.value!==confirmation.value){
  error.textContent=uiText("Пароли не совпадают.");
  confirmation.setAttribute('aria-invalid','true');
  confirmation.setAttribute('aria-describedby','login-error');
  confirmation.focus();
  return;
 }
 button.disabled=true;
 try{
  const result=await api(session.configured?'/api/login':'/api/setup',fields(loginForm,session.configured?['username','password']:['username','password','password_confirm']));
  session={...session,...result,configured:true};
  loginForm.reset();
  showPassword(false);
  await boot();
 }catch(e){error.textContent=e.message}
 finally{button.disabled=false}
};
$('#logout').onclick=async()=>{
 $('#appearance-error').textContent='';
 try{await api('/api/logout',{});showLogin();await boot()}
 catch(e){if($('#appearance').open)$('#appearance-error').textContent=e.message;else toast(e.message,true)}
};
$('#confirm-apply').onclick=async()=>{
 const button=$('#confirm-apply'), preview=pendingPlan;
 if(!preview||button.disabled)return;
 const reboot=preview.action==='router_reboot';
 const egress=actionEditor(preview.action);
 if(egress&&preview.savedDraft.editor.snapshot()!==preview.savedDraft.snapshot){
  $('#confirm').close();
  toast(uiText("Настройки изменились. Проверьте их ещё раз."),true);
  return;
 }
 $('#confirm-error').textContent='';
 button.disabled=true;
 try{
  if(preview.update){
   if(panelUpdateTask){$('#confirm').close();openUpdateStatus();return;}
   pendingPlan=null;
   $('#confirm').close();
   await applyPanelUpdate(preview);
   return;
  }
  if(reboot)$('#router-reboot').dataset.rebootUntil=String(Date.now()+60000);
  const job=await api('/api/actions/apply',{plan_id:preview.id});
  if(pendingPlan!==preview||!session.authenticated)return;
  if((reboot||egress||policyHook.handles(preview.action))&&!job?.id)throw Error(uiText("Результат пока неизвестен"));
  pendingPlan=null;
  $('#confirm').close();
  await showJob(job.id,preview.savedDraft,preview.action);
 }catch(e){
  if(reboot&&pendingPlan===preview){
   // A dropped apply response may mean the reboot already started.
   pendingPlan=null;
   button.hidden=true;
   const uncertain=!e.status||e.status>=500;
   if(!uncertain)delete $('#router-reboot').dataset.rebootUntil;
   $('#confirm-error').textContent=uncertain?uiText("Результат пока неизвестен")+'. '+uiText("Роутер не подтвердил команду перезагрузки. Проверьте его состояние перед повтором."):e.message;
   $('#confirm .dialog-actions [value=cancel]').textContent=uiText("Закрыть");
   $('#confirm .dialog-actions [value=cancel]').focus();
   return;
  }
  if((egress||policyHook.handles(preview.action)||['wake','exit_failover'].includes(preview.action))&&pendingPlan===preview){
    if(egress)void egress.load();
    if(policyHook.handles(preview.action))void policyHook.recheck();
    if(preview.action==='exit_failover')void refresh();
   pendingPlan=null;
   button.hidden=true;
   $('#confirm-error').textContent=(!e.status||e.status>=500?uiText("Результат пока неизвестен")+'. ':'')+e.message;
   return;
  }
  if(changesNetwork(preview.action)&&pendingPlan===preview&&session.authenticated&&(!e.status||e.status>=500)){
   // The server might already be switching. Read state instead of applying twice.
   pendingPlan=null;
   button.hidden=true;
   $('#confirm-error').textContent=uiText("Результат пока неизвестен")+'. '+e.message;
   clearNetworkView();
   void refresh(false,{});
   return;
  }
  if($('#confirm').open)$('#confirm-error').textContent=e.message;
  else toast(e.message,true);
 }finally{button.disabled=false;}
};
for(const type of ['cancel','submit'])$('#confirm').addEventListener(type,event=>{
 if($('#confirm-apply').disabled)event.preventDefault();
});
$('#confirm').addEventListener('close',()=>{
 const old=pendingPlan;pendingPlan=null;old?.restoreDraft?.();
 if(!old)return;
 api('/api/actions/cancel',{plan_id:old.id}).catch(error=>toast(error.message,true));
 if(policyHook.handles(old.action))void policyHook.recheck();
});
$('#job-close').onclick=()=>$('#job-dialog').close();
$('#job-dialog').addEventListener('close',()=>{if(!$('#job-dialog').open)activeJob=null;});
async function refreshOverview(event){
 const button=event.currentTarget;
 if(button.getAttribute('aria-busy')==='true')return;
 button.setAttribute('aria-busy','true');
 button.setAttribute('aria-disabled','true');
 try{await refresh(true)}
 finally{button.removeAttribute('aria-busy');button.removeAttribute('aria-disabled')}
}
$('.skip-link').onclick=event=>{
 event.preventDefault();
 $('#main').focus();
};
const narrowNav=matchMedia('(max-width:760px)');
const sidebar=$('.sidebar'), menuButton=$('#menu');
const currentNavLink=()=>$('#nav [aria-current="page"]')||$('#nav a');
function mobileMenu(open){
 const active=document.activeElement;
 const wasOpen=sidebar.classList.contains('open');
 open=open&&narrowNav.matches;
 sidebar.classList.toggle('open',open);
 sidebar.inert=narrowNav.matches&&!open;
 menuButton.setAttribute('aria-expanded',String(open));
 menuButton.setAttribute('aria-label',uiText(open?'Закрыть меню':'Открыть меню'));
 menuButton.innerHTML=icon(open?'close':'menu');
 $('#menu-scrim').hidden=!open;
 document.body.classList.toggle('mobile-nav-open',open);
 for(const region of $$('.skip-link, .topbar > :not(#menu), .workspace > :not(.topbar)')) region.inert=open;
 if(open) currentNavLink().focus();
 else if(narrowNav.matches&&(wasOpen||sidebar.contains(active))) menuButton.focus();
 else if(!narrowNav.matches&&(active===menuButton||wasOpen&&document.documentElement.classList.contains('menu-collapsed'))){
  const link=currentNavLink();
  (link.getClientRects().length?link:link.parentElement.querySelector('.rail-group')).focus();
 }
}
narrowNav.addEventListener('change',()=>mobileMenu(false));
menuButton.onclick=()=>mobileMenu(!sidebar.classList.contains('open'));
$('#menu-scrim').onclick=()=>mobileMenu(false);
$('#nav').addEventListener('click',event=>{
 const link=event.target.closest('a');
 if(link&&link===currentNavLink()&&sidebar.classList.contains('open')){
  mobileMenu(false);
  $('#main').focus();
 }
});
document.addEventListener('keydown',event=>{
 if(!sidebar.classList.contains('open')||document.querySelector('dialog[open]'))return;
 if(event.key==='Escape'){event.preventDefault();mobileMenu(false);return}
 if(event.key!=='Tab')return;
 const first=$('#nav a'),last=$$('#nav a').at(-1);
 if((event.shiftKey&&document.activeElement===first)||(!event.shiftKey&&document.activeElement===last)){
  event.preventDefault();menuButton.focus();
 }else if(document.activeElement===menuButton){
  event.preventDefault();(event.shiftKey?last:first).focus();
 }
});
mobileMenu(false);
const preferredTheme=matchMedia('(prefers-color-scheme: dark)');
function applyTheme(mode){if(!['auto','light','dark'].includes(mode))mode='auto';document.documentElement.dataset.theme=mode==='auto'?(preferredTheme.matches?'dark':'light'):mode;$('#theme-mode').value=mode;localStorage.setItem('ts-panel-theme',mode)}
applyTheme(localStorage.getItem('ts-panel-theme')||'auto');preferredTheme.addEventListener('change',()=>{if($('#theme-mode').value==='auto')applyTheme('auto')});
function routerWebURL(path){
 return location.protocol+'//'+location.hostname+path;
}
function initAppearance(){
 const drawer=$('#appearance');
 $('#theme-mode').onchange=e=>applyTheme(e.target.value);
 for(const link of $$('[data-keenetic-path]',drawer))link.href=routerWebURL(link.dataset.keeneticPath);
 $('#theme').onclick=()=>{
  $('#appearance-error').textContent='';
  drawer.showModal();
  drawer.scrollTop=0;
 };
 $('#appearance-close').onclick=()=>drawer.close();
 $('#appearance-search').onclick=()=>{
  drawer.close();
  $('#settings-search-open').click();
 };
 drawer.addEventListener('click',event=>{
  if(event.target===drawer&&event.clientX<drawer.getBoundingClientRect().left)drawer.close();
 });
 $('#router-reboot').onclick=()=>{
  drawer.close();
  void plan('router_reboot');
 };
}
initAppearance();
function collapseMenu(collapsed){document.documentElement.classList.toggle('menu-collapsed',collapsed);$('#collapse-menu').setAttribute('aria-expanded',String(!collapsed));$('#collapse-menu').setAttribute('aria-label',collapsed?uiText("Показывать меню"):uiText("Скрывать меню"));localStorage.setItem('ts-panel-menu-collapsed',String(collapsed))}
collapseMenu(localStorage.getItem('ts-panel-menu-collapsed')==='true');$('#collapse-menu').onclick=()=>collapseMenu(!document.documentElement.classList.contains('menu-collapsed'));
$$('.nav-group-title').forEach(title=>{
 const button=document.createElement('button');
 button.type='button';
 button.className='rail-group';
 button.title=title.textContent.trim();
 button.setAttribute('aria-label',button.title);
 button.setAttribute('aria-expanded','false');
 button.onclick=()=>{
  collapseMenu(false);
  const group=title.parentElement;
  (group.querySelector('a[aria-current="page"]')||group.querySelector('a')).focus();
 };
 title.append(button);
});
const settingsSearch=initSettingsSearch();
window.addEventListener('hashchange',()=>{
 const target=settingsSearch.takeTarget(),client=publicRoutes.takeClient();
 if(hasDrafts()&&!window.confirm(lanDraft?uiText("Покинуть раздел и сбросить несохранённые правила доступа?"):uiText("Покинуть раздел и сбросить несохранённые изменения?"))){
  history.replaceState(history.state,'','#'+page);
  return;
 }
 const fromNav=sidebar.classList.contains('open')||sidebar.contains(document.activeElement);
 mobileMenu(false);
 render();
 if(client&&page==='lan-access')lanDraft?.focusSource(client);
 else if(target&&data&&target.page===page)settingsSearch.focusTarget(target);
 else if(fromNav&&data) $('#main').focus();
});
window.addEventListener('beforeunload',event=>{
 if(!panelLanguageReload&&hasDrafts()){event.preventDefault();event.returnValue=true;}
});
setInterval(()=>{if(!document.hidden)refresh(false)},5000);
boot();

function icon(name){const paths={mail:'<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m3 6 9 7 9-7"/>',search:'<circle cx="10" cy="10" r="7"/><path d="m15 15 6 6"/>',lan:'<rect x="8" y="2" width="8" height="6" rx="1"/><path d="M12 8v4M5 16v-4h14v4"/><rect x="1.5" y="16" width="7" height="5.5" rx="1"/><rect x="15.5" y="16" width="7" height="5.5" rx="1"/>',copy:'<rect x="8" y="6" width="12" height="16" rx="1"/><path d="M16 3H4v15"/>',wifi:'<path d="M2 8a16 16 0 0 1 20 0M5 12a11 11 0 0 1 14 0M8 16a6 6 0 0 1 8 0"/><circle cx="12" cy="20" r="1" fill="currentColor" stroke="none"/>',monitor:'<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/>',globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18M5 6.5h14M5 17.5h14"/>',devices:'<rect x="2" y="4" width="14" height="10" rx="1"/><path d="M7 14v5M4 19h10"/><rect x="18" y="8" width="4" height="12" rx="1"/>',shield:'<path d="M12 2 21 6v6c0 5-5 8-9 10-4-2-9-5-9-10V6Z"/>',settings:'<path d="m9 3-.7 2.3-2 .9-2.2-.5-2 3.5 1.6 1.8v2.2L2.1 15l2 3.5 2.2-.5 2 .9L9 21h4l.7-2.1 2-.9 2.2.5 2-3.5-1.6-1.8V11l1.6-1.8-2-3.5-2.2.5-2-.9L13 3Z"/><circle cx="11" cy="12" r="3"/>',external:'<path d="M14 3h7v7M21 3l-11 11M10 4H4v16h16v-6"/>',edit:'<path d="m15 4 5 5-11 11H4v-5ZM13 6l5 5"/>',pulse:'<path d="M2 15h5l3-10 4 15 3-9 2 4h3"/>',refresh:'<path d="M20 10a8 8 0 1 0 0 6M20 3v7h-7"/>',theme:'<circle cx="12" cy="12" r="9"/><path d="M12 3v18"/>',menu:'<path d="M3 6h18M3 12h18M3 18h18"/>',close:'<path d="m6 6 12 12M18 6 6 18"/>',arrow:'<path d="m12 5-7 7 7 7M5 12h15"/>',eyeOff:'<path fill="currentColor" stroke="none" fill-rule="evenodd" d="M1 12Q4.5 4 12 4T23 12Q19.5 20 12 20T1 12ZM7 12a5 5 0 1 0 10 0 5 5 0 1 0-10 0Z"/><circle cx="12" cy="12" r="2" fill="currentColor" stroke="none"/><path d="M3 21 21 3"/>',eye:'<path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>',route:'<circle cx="5" cy="5" r="2"/><circle cx="19" cy="19" r="2"/><path d="M5 7v9a3 3 0 0 0 3 3h9M19 17V8a3 3 0 0 0-3-3H7"/>'};return `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">${paths[name]||paths.globe}</svg>`}
function egressLabel(id,label){
 if(['system','xkeen','xkeen-rules'].includes(id)||label==='Основной провайдер — напрямую')return uiText(label);
 return label;
}
async function loadEgress(){
 const root=$('#egress-section');
 try{
  const {current,choices}=await api('/api/egress');
  if(!root?.isConnected)return;
  if(!current?.target||!Array.isArray(choices))throw Error(uiText("Роутер вернул неполный ответ. Проверьте соединение."));
  const known=choices.some(x=>x.id===current.target);
  const title=egressLabel(current.target,current.label||current.target);
  const label=$('#xkeen-current-egress');
  if(label)label.textContent=title+(known?'':' '+uiText("— нет подключения"));
  const external=page==='routes'||page==='xkeen';
  root.innerHTML=`${label?'':`<h3>${external?uiText("Выход для внешних адресов"):uiText("Через что раздавать интернет")}</h3>`}
   <p class="muted small">${uiText("Выбранная политика действует на все публичные маршруты и всех клиентов этого Exit Node. Локальные сети остаются доступны напрямую.")}</p>
   <p class="muted small">${uiText("Перед остановкой XKeen отзовите публичные маршруты и выберите другую политику.")}</p>
   <form id="egress-form">
    <label>${uiText("Подключение или политика")}
     <select name="target" aria-label="${external?uiText("Выход для внешних адресов"):uiText("Выход для клиентов Exit node")}" aria-describedby="exit-provider-note">
      ${known?'':`<option selected disabled value="">${E(title)} ${uiText("— нет подключения")}</option>`}
      ${choices.map(x=>`<option value="${E(x.id)}" ${x.id===current.target?'selected':''} ${!x.available?'disabled':''}>${E(egressLabel(x.id,x.label))}${!x.available?` ${uiText("— нет подключения")}`:''}</option>`).join('')}
     </select>
    </label>
    <p class="egress-status">${uiText("Сейчас:")} ${E(title)}.</p>
    <p id="exit-provider-note" class="muted small" role="status"></p>
    <div class="form-actions"><button type="submit">${uiText("Проверить и применить")}</button></div>
   </form>`;
  decorateFields(root);
  const form=$('#egress-form'),select=form.elements.target,submit=$('[type=submit]',form),note=$('#exit-provider-note');
  bindSettingsForm(form,['target'],'egress');
  const update=()=>{
   const option=choices.find(x=>x.id===select.value);
   submit.disabled=option?.available!==true;
   note.textContent=option?.id==='xkeen-rules'?
    uiText("XKeen выбирает маршрут для внешних адресов, доступных через этот роутер по Tailscale. Явные исключения XKeen идут через основной выход роутера. IPv6 блокируется. Настройки LAN и самого XKeen не меняются."):
    uiText("LAN и связь между устройствами Tailscale сохраняются. VPN выбирается через его политику Keenetic. При отказе выбранного выхода другой провайдер не используется. IPv6 без рабочего выхода блокируется.");
  };
  select.onchange=update;
  $('.draft-actions button',form).addEventListener('click',update);
  update();
 }catch(e){if(root?.isConnected){root.textContent=e.message;const label=$('#xkeen-current-egress');if(label)label.textContent=uiText("Нет данных")}}
}
function openDevice(id){const peer=[data.tailscale.self,...data.tailscale.peers].find(n=>String(n.ID)===id);const card=data.devices?.[id];if(!peer||!card)return;activeDevice={id,revision:card.revision};$('#device-title').textContent=peer.HostName||peer.DNSName||uiText("Устройство");$('#device-addresses').textContent=(peer.TailscaleIPs||[]).join(' · ');const f=$('#device-form');f.elements.notes.value=card.notes||'';f.elements.url.value=card.custom_url||'';f.elements.url.placeholder=card.url||'';$('#device-open').href=deviceURL({...peer,is_self:String(data.tailscale.self.ID)===id},card);$('#device-open').hidden=!$('#device-open').getAttribute('href');$('#device-error').textContent='';$('#device-dialog').showModal()}
$('#device-form').onsubmit=async e=>{
 e.preventDefault();
 if(!activeDevice)return;
 const device=activeDevice,f=e.target,b=f.querySelector('[type=submit]'),dialog=$('#device-dialog');
 b.disabled=true;
 $('#device-error').textContent='';
 try{
  const card=await api('/api/devices',{...device,notes:f.elements.notes.value,url:f.elements.url.value.trim()});
  if(!session.authenticated||!data)return;
  data.devices[device.id]=card;
  if(activeDevice===device&&dialog.open)dialog.close();
  if(!dialog.open&&!hasDrafts()&&['overview','peers'].includes(page))await render();
  toast(uiText("Карточка устройства сохранена"));
 }catch(err){
  if(activeDevice===device&&dialog.open)$('#device-error').textContent=err.message;
  else toast(err.message,true);
 }finally{b.disabled=false}
};
$('#device-close').onclick=()=>$('#device-dialog').close();
$('#theme').innerHTML=icon('settings');$$('[data-nav-icon]').forEach(e=>e.innerHTML=icon(e.dataset.navIcon));

function deviceURL(peer,card){return peer.is_self&&!card.custom_url?location.origin+'/':card.url||''}
function decorateFields(root){
 $$('label',root).forEach(label=>{if(label.classList.contains('outlined-field')||label.classList.contains('check-row'))return;const input=[...label.children].find(e=>e.matches('input:not([type=checkbox]),select,textarea'));if(!input)return;const caption=document.createElement('span');caption.className='field-caption';[...label.childNodes].filter(n=>n!==input&&!(n.nodeType===1&&n.matches('button'))).forEach(n=>caption.append(n));label.prepend(caption);label.classList.add('outlined-field')});
 $$('input[type=checkbox]',root).forEach(input=>input.setAttribute('role','switch'));
}
decorateFields(document);
$$('[data-ui-icon]').forEach(e=>e.innerHTML=icon(e.dataset.uiIcon));
$$('.dialog-head .icon-button').forEach(e=>e.innerHTML=icon('close'));
showPassword(false);
$('#show-password').onclick=()=>showPassword(loginForm.elements.password.type==='password');

function panelAccessView(){return `<div class="keyline"></div><div class="split"><section class="surface"><h2>${uiText("Учётная запись панели")}</h2><p class="muted small">${uiText("Отдельные логин и пароль TailscaleKeen. После сохранения другие сеансы будут завершены.")}</p><form id="account-form"><label>${uiText("Логин")}<input name="username" autocomplete="username" required maxlength="64" value="${E(session.user||'')}"></label><label>${uiText("Текущий пароль")}<input name="current_password" type="password" autocomplete="current-password" required maxlength="256"></label><label>${uiText("Новый пароль")}<input name="password" type="password" autocomplete="new-password" required minlength="6" maxlength="256"></label><label>${uiText("Повторите новый пароль")}<input name="password_confirm" type="password" autocomplete="new-password" required minlength="6" maxlength="256"></label><p id="account-error" class="error" role="alert"></p><button type="submit" class="primary">${uiText("Сохранить учётную запись")}</button></form><p class="muted small recovery-hint">${uiText("Если пароль забыт, в SSH:")} <code>tailscalekeen reset-password</code></p></section><section class="surface"><h2>${uiText("Доступ к панели")}</h2><form id="panel-port-form"><label>${uiText("Порт панели")}<input name="port" type="number" min="1024" max="65535" step="1" required value="${E(data.config.port)}"></label><p class="muted small">${uiText("Откройте новый адрес и подтвердите, что панель работает. До подтверждения прежний адрес остаётся доступным. Через две минуты неподтверждённое изменение отменяется.")}</p><p id="panel-port-error" class="error" role="alert"></p><button type="submit">${uiText("Изменить порт")}</button></form><p id="panel-port-status" class="muted small recovery-hint"></p></section></div>`}
function bindPanelAccess(){
 const form=$('#account-form');if(form)form.onsubmit=async e=>{e.preventDefault();const b=form.querySelector('[type=submit]');$('#account-error').textContent='';try{if(form.elements.password.value!==form.elements.password_confirm.value)throw Error(uiText("Пароли не совпадают."));b.disabled=true;credentialsBusy=true;while(refreshBusy)await new Promise(resolve=>setTimeout(resolve,25));const result=await api('/api/password',fields(form,['username','current_password','password','password_confirm']));form.reset();session={...session,...result};await boot();toast(uiText("Учётная запись сохранена. Другие сеансы завершены."))}catch(e){if($('#account-error'))$('#account-error').textContent=e.message}finally{credentialsBusy=false;b.disabled=false}};
 const port=$('#panel-port-form');if(port)port.onsubmit=async e=>{e.preventDefault();if(credentialsBusy){toast(uiText("Дождитесь сохранения учётной записи."));return}$('#panel-port-error').textContent='';const b=port.querySelector('button');b.disabled=true;try{const value=await api('/api/panel-port/begin',{port:Number(port.elements.port.value)});if(value.unchanged){toast(uiText("Этот порт уже используется"));return}await showPortTrial(value.id)}catch(e){$('#panel-port-error').textContent=e.message}finally{b.disabled=false}}
}
async function loadPanelSettings(){
 const note=$('#panel-port-status'), username=$('#account-form').elements.username;
 try{
  const settings=await api('/api/panel-settings');
  if(!note.isConnected)return;
  note.textContent=settings.pending?`${uiText("Проверяется порт")} `+settings.pending.new_port+`${uiText(". Прежний порт")} `+settings.pending.old_port+` ${uiText("пока доступен.")}`:`${uiText("Текущий порт:")} `+settings.port+'.';
  if(username.value===username.defaultValue)username.value=username.defaultValue=settings.username;
 }catch(e){if(note.isConnected)toast(e.message,true);}
}
let portTrial=null;
function portURL(port,hash){const u=new URL(location.href);u.port=String(port);u.pathname='/';u.search='';u.hash=hash;return u.href}
async function showPortTrial(id){const settings=await api('/api/panel-settings'),p=settings.pending;if(!p||p.id!==id){toast(uiText("Проверка порта уже завершена. Используйте прежний адрес, если изменение не было подтверждено."),true);return}portTrial=p;const atNew=Number(location.port||(location.protocol==='https:'?443:80))===p.new_port;$('#port-message').textContent=atNew?`${uiText("Новый адрес открылся. Подтвердите смену порта до")} `+new Date(p.expires_at*1000).toLocaleTimeString(panelLocale)+'.':`${uiText("Откройте новый адрес и подтвердите смену. До")} `+new Date(p.expires_at*1000).toLocaleTimeString(panelLocale)+` ${uiText("прежний адрес остаётся доступным.")}`;$('#port-old-link').href=portURL(p.old_port,'system');$('#port-old-link').textContent=$('#port-old-link').href;$('#port-new-link').href=portURL(p.new_port,'port-confirm='+p.id);$('#port-new-link').hidden=atNew;$('#port-confirm').hidden=!atNew;$('#port-error').textContent='';if(!$('#port-dialog').open)$('#port-dialog').showModal()}
$('#port-confirm').onclick=async()=>{try{await api('/api/panel-port/confirm',{id:portTrial.id});$('#port-dialog').close();location.hash='system';await boot();toast(uiText("Новый порт сохранён"))}catch(e){$('#port-error').textContent=e.message}};
$('#port-cancel').onclick=async()=>{try{const result=await api('/api/panel-port/cancel',{});location.href=portURL(result.port,'system')}catch(e){$('#port-error').textContent=e.message}};
$('#port-dialog-close').onclick=()=>$('#port-dialog').close();

async function checkPanelUpdate(){
 if(panelUpdateTask){openUpdateStatus();return;}
 const button=$('#check-panel-update'),note=$('#panel-update-info');
 button.disabled=true;note.textContent=uiText("Проверяю стабильные релизы GitHub…");
 try{
  const info=await api('/api/panel-updates?fresh=1');
  if(!note.isConnected)return;
  note.textContent=info.available?`${uiText("Установлена")} ${info.current}${uiText(". Доступна")} ${info.latest}.`:`${uiText("Установлена актуальная панель")} ${info.current}.`;
  if(info.available)await plan('update_panel');
 }catch(error){if(note.isConnected){note.textContent=error.message;toast(error.message,true);}}
 finally{button.disabled=false;}
}
const updateKey='tailscalekeen-update', updateAckKey='tailscalekeen-update-ack';
const runningUpdateStates=['preparing','prepared','installing','checking'];
const terminalUpdateStates=['done','rolled_back','error'];
let panelUpdateTask=null, updateWatcher=null, updateUncertain=false, showUpdateAfterLogin=false;
try{
 const saved=JSON.parse(localStorage.getItem(updateKey)||'null');
 if(saved&&typeof saved.version==='string'&&Number.isFinite(saved.at))panelUpdateTask=saved;
}catch{localStorage.removeItem(updateKey);}

function rememberUpdate(task){
 panelUpdateTask=task;
 const {transaction,version,at,job,final,message,installed}=task;
 localStorage.setItem(updateKey,JSON.stringify(final?{transaction,version,at,final,message,installed}:{transaction,version,at,job}));
}
function describeUpdate(task){
 const titles={done:uiText("Панель обновлена"),rolled_back:uiText("Восстановлена прежняя версия"),error:uiText("Обновление не завершено"),installed:uiText("Установленная версия подтверждена")};
 $('#panel-update-heading').textContent=titles[task.final]||(updateUncertain?uiText("Результат пока неизвестен"):uiText("Обновление TailscaleKeen"));
 $('#panel-update-message').textContent=panelMessage(task.message)||uiText("Роутер готовит обновление. Во время перезапуска связь может прерваться.");
 $('#panel-update-version').textContent=task.installed?`${uiText("Установленная версия")} `+task.installed:`${uiText("Версия обновления")} `+task.version;
 $('#panel-update-retry').hidden=!updateUncertain;
 const failure=task.transaction&&['error','rolled_back'].includes(task.final);
 $('#panel-update-details').hidden=!session.authenticated||!failure;
 $('#panel-update-login').hidden=session.authenticated||!failure;
 if($('#panel-update-details').hidden){$('#panel-update-detail').hidden=true;$('#panel-update-detail').textContent='';}
 $('#panel-update-dismiss').textContent=task.final?uiText("Закрыть"):updateUncertain?uiText("Завершить проверку"):uiText("Скрыть");
}
function showUpdateDialog(){
 if(!panelUpdateTask)return;
 describeUpdate(panelUpdateTask);
 const dialog=$('#panel-update-dialog');
 if(!dialog.open)dialog.showModal();
}
function openUpdateStatus(){
 showUpdateDialog();
 if(panelUpdateTask&&!panelUpdateTask.final)void watchPanelUpdate();
}
function dismissUpdate(){
 const task=panelUpdateTask;
 if(task&&(task.final||updateUncertain)){
  if(task.final&&task.transaction)localStorage.setItem(updateAckKey,task.transaction);
  localStorage.removeItem(updateKey);panelUpdateTask=null;updateUncertain=false;
 }
 $('#panel-update-dialog').close();
 $('#panel-update-detail').textContent='';$('#panel-update-detail').hidden=true;
}
$('#panel-update-dismiss').onclick=dismissUpdate;
window.addEventListener('storage',event=>{
 if(event.key===updateAckKey&&event.newValue&&panelUpdateTask?.transaction===event.newValue){
  panelUpdateTask=null;updateUncertain=false;$('#panel-update-dialog').close();
 }
});
$('#panel-update-dialog').addEventListener('cancel',event=>{event.preventDefault();dismissUpdate();});
$('#panel-update-retry').onclick=()=>{if(panelUpdateTask&&!updateWatcher)void watchPanelUpdate();};
$('#panel-update-login').onclick=()=>{
 showUpdateAfterLogin=true;$('#panel-update-dialog').close();void boot();
};
$('#panel-update-details').onclick=async()=>{
 const task=panelUpdateTask, button=$('#panel-update-details'), output=$('#panel-update-detail');
 if(!task?.transaction||!session.authenticated)return;
 button.disabled=true;
 try{
  let detail=task.applyError;
  if(!detail){
   const job=await updateStatusResponse('/api/jobs/'+encodeURIComponent(task.transaction));
   if(job?.id===task.transaction&&job.panel_update_version===task.version)detail=job.error;
  }
  if(!detail){
   const journal=await updateStatusResponse('/api/panel-update-status');
   if(journal?.id===task.transaction&&journal.version===task.version&&journal.state===task.final)detail=journal.error||journal.message;
  }
  if(task===panelUpdateTask&&session.authenticated){
   output.textContent=panelMessage(detail)||uiText("Причина для этой операции не сохранилась в журнале.");
   output.hidden=false;
  }
 }catch{if(task===panelUpdateTask&&session.authenticated){output.textContent=uiText("Не удалось загрузить подробности. Проверьте связь и повторите запрос.");output.hidden=false;}}
 finally{button.disabled=false;}
};

function finishUpdate(task,state,message,installed,reload=false){
 if(task!==panelUpdateTask||task.final)return;
 // The result survives logout. Keep authenticated job errors and journal details out of storage.
 if(state==='done')message="Роутер подтвердил завершение обновления.";
 if(state==='error')message="Роутер не завершил обновление. Подробности доступны после входа.";
 if(state==='rolled_back')message="Роутер восстановил предыдущую версию панели.";
 Object.assign(task,{final:state,message,installed});
 updateUncertain=false;
 rememberUpdate(task);
 showUpdateDialog();
 if(reload&&!hasDrafts())location.reload();
}
async function applyPanelUpdate(preview){
 const task={...preview.update,at:Date.now()};
 rememberUpdate(task);
 updateUncertain=false;
 openUpdateStatus();
 try{
  const job=await api('/api/actions/apply',{plan_id:preview.id});
  if(panelUpdateTask===task&&!task.final){task.job=job.id;rememberUpdate(task);}
 }catch(error){
  if(panelUpdateTask!==task||task.final)return;
  if([400,403,404,409,429].includes(error.status)){
   task.applyError=error.message;
   finishUpdate(task,'error',error.message,session.version);
  }else{
   task.message=uiText("Ответ на запрос установки не получен. Проверяем состояние операции на роутере.");
   describeUpdate(task);
  }
 }
}
function observeLatestUpdate(result,installed){
 if(panelUpdateTask?.final)describeUpdate(panelUpdateTask);
 if(panelUpdateTask?.final&&showUpdateAfterLogin&&session.authenticated){
  showUpdateAfterLogin=false;showUpdateDialog();
 }
 if(panelUpdateTask?.final&&installed&&panelUpdateTask.installed&&installed!==panelUpdateTask.installed){
  $('#panel-update-version').textContent=`${uiText("Сейчас установлена")} `+installed+`${uiText(". После операции —")} `+panelUpdateTask.installed+'.';
 }
 if(panelUpdateTask||location.hash!=='#system'||!result?.id||!result.version||result.id===localStorage.getItem(updateAckKey))return;
 const finished=terminalUpdateStates.includes(result.state);
 const timestamp=finished?result.finished_at:result.started_at;
 const age=Date.now()-Number(timestamp)*1000;
 if(!Number.isFinite(age)||age < -300000||age>86400000)return;
 if(!finished&&!runningUpdateStates.includes(result.state))return;
 if(result.state==='done'&&result.version!==installed)return;
 const task={transaction:result.id,version:result.version,at:Date.now()};
 rememberUpdate(task);
 if(finished){
  finishUpdate(task,result.state,result.message,installed);
 }else openUpdateStatus();
}
async function loadPanelUpdateStatus(){
 try{
  const result=await api('/api/panel-update-status');
  const note=$('#panel-update-info');
  if(note&&result.state)note.textContent=`${uiText("Последняя операция —")} `+panelMessage(result.message||result.state).replace(/[.!]$/,'')+`${uiText(". Установленная версия")} `+data.panel_version+'.';
  observeLatestUpdate(result,data.panel_version);
 }catch(error){if($('#panel-update-info'))toast(error.message,true);}
}
async function updateStatusResponse(url){
 const response=await fetch(url,{credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(5000)});
 if(!response.ok)return null;
 return response.json();
}
async function watchPanelUpdate(){
 const task=panelUpdateTask;
 if(!task||task.final||updateWatcher)return;
 updateWatcher=task;
 updateUncertain=false;
 const until=Date.now()+180000;
 try{
  do{
   try{
    if(booting)await booting;
    const url='/api/session'+(task.transaction?'?update_id='+encodeURIComponent(task.transaction):'');
    const current=await updateStatusResponse(url);
    if(task!==panelUpdateTask||task.final)return;
    if(!current?.version)throw Error();
    task.installed=current.version;
    let result=current.panel_update||{};
    // Rollback may restore a build that lacks a transaction id on the public endpoint.
    if(!result.id&&result.state&&result.version===task.version&&current.authenticated){
     result=await updateStatusResponse('/api/panel-update-status')||result;
    }
    if(task!==panelUpdateTask||task.final)return;
    if(!task.transaction&&task.job&&task.job===result.id){task.transaction=result.id;rememberUpdate(task);}
    if(task.transaction&&result.id===task.transaction&&result.version===task.version){
     if(terminalUpdateStates.includes(result.state)&&(result.state!=='done'||current.version===task.version)){
      finishUpdate(task,result.state,result.message,current.version,result.state==='done');
      return;
     }
     task.message=result.state==='done'?uiText("Роутер завершил операцию. Проверяем запущенную версию."):result.message;
    }else if(!task.transaction&&current.version===task.version){
     // Old clients saved just a target version. Only the running version can be confirmed.
     if(result.version===task.version&&result.id)task.transaction=result.id;
     finishUpdate(task,'installed',"Роутер отвечает на запрошенной версии панели.",current.version,true);
     return;
    }else{
     task.message=!current.authenticated&&result.state&&!result.id?uiText("Войдите в панель, чтобы проверить результат обновления прежней версии."):
      uiText("Ожидаем подтверждения операции от роутера.");
    }
   }catch{if(task===panelUpdateTask&&!task.final)task.message=uiText("Ожидаем восстановления связи с панелью.");}
   if(task!==panelUpdateTask||task.final)return;
   describeUpdate(task);
   await new Promise(resolve=>setTimeout(resolve,1800));
  }while(Date.now()<until);
  updateUncertain=true;
  task.message=uiText("Роутер пока не подтвердил результат. Кнопка ниже повторяет только проверку состояния.");
  showUpdateDialog();
 }finally{if(updateWatcher===task)updateWatcher=null;}
}
if(panelUpdateTask)openUpdateStatus();
