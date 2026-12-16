'use strict';

// Inventory is read-only. Only a separate, verified Wake-on-LAN target
// can reach the one-shot plan/apply confirmation.
const wakePanel=(()=>{
 function status(d){
  return d.state==='online'?uiText("В сети"):d.state==='offline'?uiText("Не в сети"):uiText("Сохранено в панели. Статус неизвестен.");
 }
 function segment(d){
  return [d.bridge,d.subnet].filter(Boolean).join(' · ');
 }
 function details(d,showSegment=true){
  return `<div class="change-row"><strong><span dir="auto">${E(d.name||d.mac)}</span></strong>
   <span>MAC ${E(d.mac)} · ${d.ip?E(d.ip):uiText("IPv4 неизвестен")}</span><br>
   ${showSegment?`<span>${uiText("Сегмент LAN")} · ${E(segment(d))}</span><br>`:''}
   <span class="muted">${status(d)}</span></div>`;
 }
 let local=false;
 function reset(){local=false}
 function tabs(){
  return `<div class="serve-tabs client-tabs" role="group" aria-label="${uiText("Клиенты")}">
    <button id="tailscale-clients-tab" type="button" aria-pressed="${!local}">Tailscale</button>
    <button id="router-clients-tab" type="button" aria-pressed="${local}">${uiText("Клиенты роутера")}</button>
   </div>`;
 }
 function view(){
  return intro(uiText("Клиенты"),uiText("Выберите устройство, чтобы посмотреть сведения о подключении или разбудить его по сети."))+tabs()+`
   <div class="router-toolbar">
    <span id="router-count" role="status">${uiText("Загрузка…")}</span>
    <label class="router-toggle"><input type="checkbox" id="router-show-offline" checked>${uiText("Клиенты не в сети")}</label>
    <input type="search" class="search" id="router-client-search" aria-label="${uiText("Найти клиента")}" placeholder="${uiText("Имя, IP или MAC")}">
    <button type="button" id="wake-refresh" class="icon-button" disabled aria-label="${uiText("Обновить")}" title="${uiText("Обновить")}">${icon('refresh')}</button>
   </div>
   <div id="router-clients-error" class="error" role="alert"></div>
   <div id="router-client-list" aria-busy="true"></div>`;
 }
 function label(d){
  return d.online?uiText("В сети"):d.saved?uiText("Сохранено в панели. Статус неизвестен."):uiText("Не в сети");
 }
 function info(d){
  const speed=d.txrate_mbps||d.speed_mbps;
  const rate=speed?speed.toLocaleString(panelLocale)+' '+uiText("Мбит/с"):'';
  const medium=d.connection==='Ethernet'?uiText("По проводу"):d.connection;
  const link=[rate,d.security].filter(Boolean).join(' ');
  const port=d.port!=null?uiText("Порт")+' '+d.port:d.rssi_dbm!=null?d.rssi_dbm+' dBm':'';
  return [
   [uiText("Адрес"),d.ip||uiText("IPv4 неизвестен"),d.mac],
   [uiText("Сегмент"),d.segment||d.bridge||(!d.online&&!d.saved?uiText("Не в сети"):'—'),medium],
   [uiText("Соединение"),link||'—',port],
   [uiText("Трафик"),d.rx_bytes!=null?'↓ '+bytes(d.rx_bytes):'—',d.tx_bytes!=null?'↑ '+bytes(d.tx_bytes):''],
   [uiText("Политика"),d.policy||(d.registered?uiText("Политика по умолчанию"):'—')],
   [uiText("Приоритет трафика"),d.priority??'—']
  ];
 }
 function row(d){
  const cells=info(d);
  return `<tr><td><button type="button" data-router-client="${E(d.mac)}" aria-haspopup="dialog">
    <span class="router-dot${d.online?' online':''}" role="img" aria-label="${E(label(d))}" title="${E(label(d))}"></span><bdi>${E(d.name||d.ip||d.mac)}</bdi>
   </button></td>${cells.map(([k,v,sub],i)=>`<td><span class="router-caption">${k}</span><span class="${i===5&&d.priority!=null?'router-priority':''}">${E(v)}</span>${sub?`<small>${E(sub)}</small>`:''}</td>`).join('')}</tr>`;
 }
 function table(title,clients){
  if(!clients.length)return '';
  const headers=[uiText("Клиент"),...info(clients[0]).map(([k])=>k)];
  return `<section class="router-group"><h2>${title}</h2><table class="table router-table" aria-label="${title}">
   <thead><tr>${headers.map(h=>`<th scope="col">${h}</th>`).join('')}</tr></thead>
   <tbody>${clients.map(row).join('')}</tbody></table></section>`;
 }
 function bind(){
  function show(value){
   if(value===local)return;
   local=value;
   void render();
   $(local?'#router-clients-tab':'#tailscale-clients-tab')?.focus({preventScroll:true});
  }
  $('#tailscale-clients-tab').onclick=()=>show(false);
  $('#router-clients-tab').onclick=()=>show(true);
  if(!local)return;
  const list=$('#router-client-list'),search=$('#router-client-search'),offline=$('#router-show-offline');
  const owner=session,refresh=$('#wake-refresh'),notice=$('#router-clients-error'),count=$('#router-count');
  const current=()=>list.isConnected&&owner===session&&session.authenticated;
  const clients=new Map(),targets=new Map();
  function draw(){
   const term=search.value.toLowerCase().trim();
   const filtered=[...clients.values()].filter(d=>(offline.checked||d.online)&&
    [d.name,d.ip,d.mac,d.segment,d.bridge,d.policy].some(v=>String(v||'').toLowerCase().includes(term)))
    .sort((a,b)=>Number(b.online)-Number(a.online)||a.name.localeCompare(b.name,panelLocale,{numeric:true}));
   list.innerHTML=table(uiText("Незарегистрированные клиенты"),filtered.filter(d=>d.registered===false))+
    table(uiText("Зарегистрированные клиенты"),filtered.filter(d=>d.registered))+
    table(uiText("Сохранённые устройства"),filtered.filter(d=>d.saved))||
    `<p class="muted">${uiText("Нет подходящих устройств.")}</p>`;
  }
  async function load(){
   if(!current())return;
   refresh.disabled=true;
   count.textContent=uiText("Загрузка…");
   notice.textContent='';
   list.setAttribute('aria-busy','true');
   list.replaceChildren();
   clients.clear();
   targets.clear();
   const [inventory,wake]=await Promise.allSettled([api('/api/router-clients'),api('/api/wake')]);
   if(!current())return;
   for(const d of inventory.value||[])clients.set(d.mac.toLowerCase(),d);
   for(const w of wake.value||[]){
    const key=w.mac.toLowerCase();
    if(!targets.has(key))targets.set(key,[]);
    targets.get(key).push(w);
    if(!clients.has(key))clients.set(key,{name:w.name||w.mac,mac:w.mac,ip:w.ip,
     bridge:w.manual_bridge?'':w.bridge,online:w.state==='online',registered:w.state==='saved'?undefined:true,saved:w.state==='saved'});
   }
   const errors=[inventory,wake].filter(r=>r.status==='rejected').map(r=>r.reason.message);
   notice.textContent=errors.join(' ');
   const known=[...clients.values()].filter(d=>!d.saved);
   count.textContent=uiText("В сети")+': '+known.filter(d=>d.online).length+'/'+known.length;
   list.setAttribute('aria-busy','false');
   refresh.disabled=false;
   draw();
  }
  search.oninput=offline.onchange=draw;
  refresh.onclick=load;
  list.onclick=event=>{
   const button=event.target.closest('tr')?.querySelector('[data-router-client]');
   if(!button||!current())return;
   const key=button.dataset.routerClient.toLowerCase(),client=clients.get(key);
   if(!client)return;
   button.focus({preventScroll:true});
   showCard(client,targets.get(key)||[]);
  };
  void load();
 }
 function showCard(d,rows){
  if(preparingPlan||pendingPlan||$('dialog[open]'))return;
  const owner=session,dialog=document.createElement('dialog');
  const manual=rows.length>1||rows[0]?.manual_bridge;
  const active=d.online||rows.some(item=>item.state==='online');
  const allow=!active&&d.registered!==false&&rows.length>0;
  dialog.id='router-client-card';
  dialog.setAttribute('aria-labelledby','wake-heading');
  dialog.innerHTML=`<div class="dialog-head"><h2 id="wake-heading" dir="auto">${E(d.name||d.mac)}</h2><button type="button" class="icon-button" aria-label="${uiText("Закрыть")}">×</button></div>
   <div id="wake-info"><div class="router-card-status"><span>${E(label(d))}</span><button type="button" id="wake-review" aria-describedby="wake-hint" disabled>${uiText("Разбудить по сети")}</button></div>
   <dl class="router-details">${info(d).map(([k,v,sub])=>`<dt>${k}</dt><dd>${E([v,sub].filter(x=>x!=null&&x!=='').join(' · '))}</dd>`).join('')}</dl>
   <div id="wake-target" role="status"></div></div>
   <div id="wake-segment" hidden>
    <p class="muted" id="wake-segment-hint">${uiText("Роутер не помнит сегмент устройства. Укажите, к какой сети подключён компьютер. Пакет уйдёт только в эту сеть.")}</p>
    <label class="outlined-field"><span class="field-caption">${uiText("Сегмент LAN")}</span><select id="wake-bridge" aria-describedby="wake-segment-hint"></select></label>
   </div>
   <p class="muted" id="wake-hint"></p>`;
  $('#main').append(dialog);
  const review=$('#wake-review'),bridge=$('#wake-bridge');
  $('#wake-segment').hidden=bridge.disabled=!allow||!manual;
  if(!bridge.disabled){
   bridge.add(new Option(uiText("Выберите сегмент"),''));
   for(const device of rows)bridge.add(new Option(segment(device),device.id));
  }
  const selected=()=>manual?rows.find(w=>w.id===bridge.value):rows[0];
  function update(){
   const device=selected();
   review.disabled=!allow||!device;
   $('#wake-target').textContent=allow&&device&&segment(device)!==(d.segment||d.bridge)?uiText("Сегмент LAN")+' · '+segment(device):'';
   $('#wake-hint').textContent=active?uiText("Устройство уже в сети."):d.registered===false?uiText("Для пробуждения зарегистрируйте устройство на роутере."):
    !allow?uiText("Роутер не подтвердил устройство и сегмент для пробуждения."):
    uiText("Сетевая карта должна поддерживать Wake-on-LAN. Перед отправкой пакета проверьте устройство и сегмент.");
  }
  bridge.onchange=update;
  review.onclick=()=>{
   const device=selected();
   if(owner!==session||!session.authenticated||!dialog.open||!device||review.disabled||!allow)return;
   dialog.close();
   void plan('wake',{target:device.id});
  };
  $('.icon-button',dialog).onclick=()=>dialog.close();
  dialog.onclose=()=>dialog.remove();
  update();
  dialog.showModal();
 }
 function review(device,target){
  if(!device||device.id!==target||device.state==='online')throw Error(uiText("Сведения об устройстве или сегменте изменились. Обновите список устройств."));
  $('#confirm-title').textContent=uiText("Разбудить устройство?");
  $('#confirm-changes').innerHTML=details(device);
  $('#confirm-apply').textContent=uiText("Отправить пакет");
 }
 function receipt(target,identity){
  const button=document.createElement('button'),note=document.createElement('p'),owner=session;
  button.type='button';
  button.id='wake-check';
  button.textContent=uiText("Проверить появление в сети");
  note.setAttribute('role','status');
  const current=()=>button.isConnected&&$('#job-dialog').open&&owner===session&&session.authenticated;
  button.onclick=async()=>{
   if(!current()||button.disabled)return;
   button.disabled=true;
   note.textContent=uiText("Загрузка…");
   try{
    const devices=await api('/api/wake');
    if(!current())return;
    const d=devices.find(row=>identity?row.identity===identity:row.id===target);
    note.textContent=!d?uiText("Сведения об устройстве или сегменте изменились. Обновите список устройств."):
     d.state==='online'?[uiText("Роутер видит устройство в сети."),d.ip,segment(d)].filter(Boolean).join(' · '):uiText("Роутер пока не видит устройство в сети. Проверьте ещё раз через минуту.");
   }catch(error){if(current())note.textContent=error.message}
   finally{if(current())button.disabled=false}
  };
  $('#job-result').append(note,button);
 }
 return {active:()=>local,reset,tabs,view,bind,review,receipt};
})();
