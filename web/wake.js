'use strict';

// This dialog only chooses a router-verified target. The regular one-shot
// plan/apply and job UI handle confirmation, CSRF, expiry and serialization.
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
 // A row identifies one verified (device, interface) pair. Keep the whole
 // group out of the action payload, even when there is only one possible LAN.
 function groupClients(rows){
  const groups=new Map();
  for(const d of rows){
   const key=d.mac.toLowerCase();
   if(!groups.has(key))groups.set(key,[]);
   groups.get(key).push(d);
  }
  return new Map([...groups.values()].map(group=>[group[0].id,group]));
 }
 function manual(group){
  return group.length>1||group[0]?.manual_bridge;
 }
 function open(){
  if(preparingPlan||pendingPlan||$('dialog[open]'))return;
  const owner=session,dialog=document.createElement('dialog');
  dialog.id='wake-dialog';
  dialog.setAttribute('aria-labelledby','wake-heading');
  dialog.innerHTML=`<div class="dialog-head"><h2 id="wake-heading">${uiText("Пробуждение по сети")}</h2><button type="button" class="icon-button" aria-label="${uiText("Закрыть")}">×</button></div>
   <p>${uiText("Выберите устройство в локальной сети этого роутера. На компьютере нужно заранее включить Wake-on-LAN для сетевой карты.")}</p>
   <label class="outlined-field"><span class="field-caption">${uiText("Устройство")}</span><select id="wake-client" disabled></select></label>
   <div id="wake-segment" hidden>
    <p class="muted" id="wake-segment-hint">${uiText("Роутер не помнит сегмент устройства. Укажите, к какой сети подключён компьютер. Пакет уйдёт только в эту сеть.")}</p>
    <label class="outlined-field"><span class="field-caption">${uiText("Сегмент LAN")}</span><select id="wake-bridge" aria-describedby="wake-segment-hint"></select></label>
   </div>
   <div id="wake-info" role="status"></div>
   <div class="dialog-actions"><button type="button" id="wake-review" class="primary" disabled>${uiText("Проверить выбор")}</button><button type="button" id="wake-refresh">${uiText("Обновить")}</button></div>`;
  $('#main').append(dialog);
  const select=$('#wake-client'),info=$('#wake-info'),review=$('#wake-review'),refresh=$('#wake-refresh');
  const bridge=$('#wake-bridge'),segmentBox=$('#wake-segment');
  const current=()=>dialog.isConnected&&dialog.open&&owner===session&&session.authenticated;
  let clients=new Map();
  const group=()=>clients.get(select.value)||[];
  function selected(){
   const rows=group();
   return manual(rows)?rows.find(d=>d.id===bridge.value):rows[0];
  }
  function render(){
   const device=selected(),first=group()[0];
   review.disabled=!device||device.state==='online';
   info.innerHTML=first?details(device||first,!!device):uiText("В списке есть клиенты, зарегистрированные на роутере или сохранённые в правилах LAN.");
  }
  function choose(){
   const rows=group();
   bridge.replaceChildren();
   segmentBox.hidden=bridge.disabled=!manual(rows);
   if(!bridge.disabled){
    bridge.add(new Option(uiText("Выберите сегмент"),''));
    for(const device of rows)bridge.add(new Option(segment(device),device.id));
   }
   render();
  }
  async function load(){
   const previous=select.value;
   clients.clear();
   bridge.replaceChildren();
   segmentBox.hidden=bridge.disabled=true;
   select.replaceChildren();
   review.disabled=select.disabled=refresh.disabled=true;
   info.textContent=uiText("Загрузка…");
   try{
    const rows=await api('/api/wake');
    if(!current())return;
    if(!rows.length){
     info.textContent=uiText("Подходящих устройств нет. Проверьте регистрацию клиента на роутере и доступность сегмента LAN.");
     return;
    }
    clients=groupClients(rows);
    select.add(new Option(uiText("Выберите устройство"),''));
    for(const [id,group] of clients){
     const device=group[0];
     const label=[device.name,device.ip||device.mac,manual(group)?'':device.bridge,status(device)];
     select.add(new Option([...new Set(label.filter(Boolean))].join(' · '),id));
    }
    if(clients.has(previous))select.value=previous;
    select.disabled=false;
    choose();
   }catch(error){if(current())info.textContent=error.message}
   finally{if(current())refresh.disabled=false}
  }
  select.onchange=choose;
  bridge.onchange=render;
  refresh.onclick=load;
  review.onclick=()=>{
   const device=selected();
   if(!current()||!device||review.disabled||device.state==='online')return;
   dialog.close();
   void plan('wake',{target:device.id});
  };
  $('.icon-button',dialog).onclick=()=>dialog.close();
  dialog.onclose=()=>dialog.remove();
  dialog.showModal();
  void load();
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
 return {open,review,receipt};
})();
