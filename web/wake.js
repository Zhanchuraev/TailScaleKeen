'use strict';

// This dialog only chooses a router-verified target. The regular one-shot
// plan/apply and job UI handle confirmation, CSRF, expiry and serialization.
const wakePanel=(()=>{
 function status(d){
  return d.state==='online'?uiText("В сети"):d.state==='offline'?uiText("Не в сети"):uiText("Сохранено в панели. Статус неизвестен.");
 }
 function details(d){
  return `<div class="change-row"><strong><span dir="auto">${E(d.name)}</span></strong>
   <span>${E(d.ip)} · ${E(d.bridge)}</span><br><span>MAC ${E(d.mac)}</span><br>
   <span class="muted">${status(d)}</span></div>`;
 }
 function open(){
  if(preparingPlan||pendingPlan||$('dialog[open]'))return;
  const owner=session,dialog=document.createElement('dialog');
  dialog.id='wake-dialog';
  dialog.setAttribute('aria-labelledby','wake-heading');
  dialog.innerHTML=`<div class="dialog-head"><h2 id="wake-heading">${uiText("Пробуждение по сети")}</h2><button type="button" class="icon-button" aria-label="${uiText("Закрыть")}">×</button></div>
   <p>${uiText("Выберите устройство в локальной сети этого роутера. На компьютере нужно заранее включить Wake-on-LAN для сетевой карты.")}</p>
   <label class="outlined-field"><span class="field-caption">${uiText("Устройство")}</span><select id="wake-client" disabled></select></label>
   <div id="wake-info" role="status"></div>
   <div class="dialog-actions"><button type="button" id="wake-review" class="primary" disabled>${uiText("Проверить выбор")}</button><button type="button" id="wake-refresh">${uiText("Обновить")}</button></div>`;
  $('#main').append(dialog);
  const select=$('#wake-client'),info=$('#wake-info'),review=$('#wake-review'),refresh=$('#wake-refresh');
  const current=()=>dialog.isConnected&&dialog.open&&owner===session&&session.authenticated;
  const selected=()=>clients.find(d=>d.id===select.value);
  let clients=[];
  function render(){
   const device=selected();
   review.disabled=!device||device.state==='online';
   info.innerHTML=device?details(device):uiText("В списке есть клиенты, зарегистрированные на роутере или сохранённые в правилах LAN. Для каждого должен быть известен один сегмент.");
  }
  async function load(){
   const previous=select.value;
   clients=[];
   select.replaceChildren();
   review.disabled=select.disabled=refresh.disabled=true;
   info.textContent=uiText("Загрузка…");
   try{
    const rows=await api('/api/wake');
    if(!current())return;
    if(!rows.length){
     info.textContent=uiText("Подходящих устройств нет. Проверьте регистрацию клиента на роутере, его IPv4 и сегмент LAN.");
     return;
    }
    clients=rows;
    select.add(new Option(uiText("Выберите устройство"),''));
    for(const device of rows){
     const label=device.name===device.ip?device.ip:`${device.name} · ${device.ip}`;
     select.add(new Option(`${label} · ${device.bridge} · ${status(device)}`,device.id));
    }
    if(rows.some(d=>d.id===previous))select.value=previous;
    select.disabled=false;
    render();
   }catch(error){if(current())info.textContent=error.message}
   finally{if(current())refresh.disabled=false}
  }
  select.onchange=render;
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
 function receipt(target){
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
    const d=devices.find(row=>row.id===target);
    note.textContent=!d?uiText("Сведения об устройстве или сегменте изменились. Обновите список устройств."):
     d.state==='online'?uiText("Роутер видит устройство в сети."):uiText("Роутер пока не видит устройство в сети. Проверьте ещё раз через минуту.");
   }catch(error){if(current())note.textContent=error.message}
   finally{if(current())button.disabled=false}
  };
  $('#job-result').append(note,button);
 }
 return {open,review,receipt};
})();
