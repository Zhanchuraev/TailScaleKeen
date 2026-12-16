'use strict';

// Everything here is scoped to the current view. Registration keys and URLs
// are never persisted by the browser.
const networkProfiles=(()=>{
 const t=(ru,en)=>panelLanguage==='en'?en:ru;
 const name=item=>item.nickname||item.tailnet||item.account||item.id;
 const onOff=flag=>flag===true?uiText("Включено"):flag===false?uiText("Выключено"):'—';
 const stamp=time=>Number.isFinite(time)&&time>0?new Date(time).toLocaleString(panelLocale,{dateStyle:'medium',timeStyle:'short'}):'—';
 const portal=()=>`<a href="#system">${uiText("Подключение к сети")}</a>`;
 const view=()=>intro(uiText("Профили подключения"),t('Сети Tailscale и Headscale на этом роутере. Одновременно работает один профиль.','Tailscale and Headscale networks on this router. Only one profile can be active.'),
   `<button type="button" id="profiles-reload">${uiText("Обновить")}</button>`)+
   `<div id="profiles" aria-busy="true"><p role="status">${uiText("Загрузка…")}</p></div>`;
 function keyExpiry(value){
  const expires=Date.parse(value),remaining=expires-Date.now();
  if(!Number.isFinite(expires)||expires<=0)return t('Срок не указан','No expiry reported');
  const label=stamp(expires);
  if(remaining>14*86400000)return label;
  const note=remaining<=0?t('Срок истёк','Expired'):t('Скоро истекает','Expires soon');
  return `<span class="status-badge ${remaining<=0?'bad':'warn'}">${note}</span> ${label}`;
 }
 function rows(active){
  const routes=Array.isArray(active.advertise_routes)?active.advertise_routes:null;
  return [
   [uiText("Сервер управления"),active.server||'—'],
   [uiText("Имя устройства"),active.hostname||'—'],
   [t('DNS сети','Network DNS'),onOff(active.accept_dns)],
   [t('Приём маршрутов','Accept routes'),onOff(active.accept_routes)],
   [t('Объявляемые подсети','Advertised subnets'),routes?(routes.join(', ')||uiText("Нет")):'—'],
   [t('Выход через','Exit via'),active.exit_node||t('Напрямую','Direct')],
   [t('Роутер как Exit Node','Router as exit node'),onOff(active.advertise_exit_node)],
  ];
 }
 function comparison(active,saved){
  const left=rows(active),right=rows(saved);
  return `<p class="muted small">${t('Последние известные настройки профиля','Last known profile settings')} · ${stamp(Number(saved.saved_at)*1000)}</p>
   <table class="profile-compare" role="table"><thead role="rowgroup"><tr role="row">
   <th scope="col" role="columnheader">${t('Параметр','Setting')}</th><th scope="col" role="columnheader">${t('Сейчас','Current')}</th><th scope="col" role="columnheader">${t('Сохранено','Saved')}</th>
   </tr></thead><tbody role="rowgroup">${left.map(([field,value],i)=>`<tr role="row"><th scope="row" role="rowheader">${E(field)}</th>
    <td role="cell">${E(value)}</td><td role="cell">${value===right[i][1]?E(value):`<strong>${E(right[i][1])}</strong>`}</td></tr>`).join('')}</tbody></table>`;
 }
 function card(item,previous){
  const secondary=[item.nickname&&item.tailnet,item.account!==name(item)&&item.account,item.id].filter(Boolean).join(' · ');
  const badge=item.selected?t('Активный','Active'):item.id===previous?t('Предыдущий','Previous'):'';
  return `<button class="profile-choice" data-profile-id="${E(item.id)}" type="button" aria-controls="profile-detail" aria-pressed="false">
   <span><strong>${E(name(item))}</strong><small>${E(secondary)}</small></span>${badge?`<span class="pill">${badge}</span>`:''}
  </button>`;
 }
 const precaution=()=>`<p class="note warn">${t('Связь через Tailscale прервётся. Убедитесь, что панель доступна через локальную сеть или другой канал.','Tailscale will disconnect. Make sure you can reach this panel over the LAN or another connection.')}</p>`;
 function details(item,active,blocked,previous){
  const heading=item.selected?t('Активный профиль','Active profile'):t('Выбранный профиль','Selected profile');
  const meta=item.selected?pairs([[t('Состояние','Status'),E(connectionLabel(active))],[t('Ключ устройства','Device key expiry'),keyExpiry(active.key_expiry)]]):'';
  const content=item.saved?comparison(active,item.saved):item.selected?pairs(rows(active).map(([field,value])=>[field,E(value)])):
   `<p class="muted">${t('Панель пока не сохранила настройки этой сети. После подключения здесь появятся данные клиента.','The panel has no saved settings for this network yet. Client settings will appear here after connecting.')}</p>`;
  let action='';
  if(!item.selected&&!blocked){
   action=precaution()+`<button id="profile-switch" class="primary" data-op="switch_profile">${item.id===previous?t('Вернуться к профилю','Switch back'):t('Переключиться','Switch profile')}</button>`;
  }else if(item.selected&&active.backend_state==='NeedsLogin'&&!blocked){
   action=`<button id="profile-login" class="primary" data-op="login_profile">${t('Повторить вход','Sign in again')}</button>`;
  }else if(item.selected&&active.backend_state==='NeedsMachineAuth'){
   action=`<p class="note">${t('Дождитесь одобрения на сервере.','Wait for the server to approve this device.')}</p>`;
  }else if(item.selected&&active.backend_state==='Running'){
   action=`<p class="muted small">${t('Для сравнения можно сохранить текущие параметры без ключей.','Save current settings for comparison. Keys are excluded.')}</p>
   <button id="profile-remember" data-op="remember_profile">${t('Запомнить настройки','Save settings for comparison')}</button>`;
  }
  return `<h2>${heading}</h2><h3>${E(name(item))}</h3>${meta}${content}${action}`;
 }
 function addForm(active){
  return `<h2>${uiText("Добавление профиля")}</h2>
   <p class="muted">${t('После добавления подтвердите вход в браузере или укажите ключ регистрации. Вернуться к прежней сети можно через список профилей.','After adding the network, sign in through your browser or enter an auth key below. Select your previous profile to switch back.')}</p>
   <form id="profile-form" autocomplete="off">
    <label>${t('Название профиля','Profile name')}<input name="nickname" required maxlength="32" pattern="[A-Za-z0-9][A-Za-z0-9._\\-]{0,31}" aria-describedby="profile-name-help" autocapitalize="off" spellcheck="false" placeholder="Office"></label>
    <p id="profile-name-help" class="small muted">${t('Начните с латинской буквы или цифры. Допустимы дефис, точка и подчёркивание. До 32 символов.','Start with an English letter or number. Hyphens, dots and underscores are allowed. Up to 32 characters.')}</p>
    <label>${t('Тип подключения','Connection type')}<select name="provider"><option value="cloud">Tailscale</option><option value="custom">Headscale</option></select></label>
    <label hidden>${uiText("Сервер управления")}<input type="url" name="server" disabled pattern="https://.+" required maxlength="300" autocomplete="off" placeholder="https://headscale.example.org"></label>
    <label>${uiText("Имя устройства")}<input name="hostname" value="${E(active.hostname||data.tailscale.self.HostName||'keenetic')}" required maxlength="63" autocapitalize="off" spellcheck="false"></label>
    <label>${uiText("Ключ регистрации")} <span class="small">${uiText("необязательно")}</span><input type="password" name="auth_key" autocomplete="new-password" placeholder="${uiText("Оставьте пустым для входа в браузере")}"></label>
    <p class="small muted">${t('У новой сети изначально выключены приём и объявление маршрутов, DNS сети и Exit Node.','Route acceptance and advertising, network DNS and exit node settings start disabled.')}</p>
    <p class="note warn"><strong>${t('При повторном входе в ту же учётную запись Tailscale может заменить настройки существующего профиля.','Signing in to the same account again may cause Tailscale to replace existing profile settings.')}</strong></p>
    ${precaution()}
    <div class="actions"><button type="submit" class="primary">${t('Проверить и подключить','Review and connect')}</button><button type="button" id="profile-cancel">${uiText("Отмена")}</button></div>
   </form>`;
 }
 function mount(root,result){
  const items=result.profiles, active=result.active||{};
  const selected=items.find(item=>item.selected);
  const blocked=result.blocked||(!result.revision?t('Обновите список профилей.','Refresh the profile list.'):'');
  const pending=active.backend_state==='NeedsLogin'&&active.server===data.tailscale.prefs?.ControlURL;
  root.innerHTML=(pending?authLink():'')+(blocked?`<div class="note warn" role="status">${E(panelMessage(blocked))}</div>`:'')+
   `<div class="profile-layout"><section aria-labelledby="profile-list-title">
   <h2 id="profile-list-title">${t('Сохранённые сети','Saved networks')}</h2><div class="profile-list">${items.map(item=>card(item,result.previous_id)).join('')||`<p class="muted">${t('Сохранённых сетей пока нет.','No saved networks yet.')}</p>`}</div>
   <button id="profile-add" class="profile-add" type="button" aria-controls="profile-detail" aria-expanded="false" ${blocked||result.can_add===false?'disabled':''}>${t('+ Добавить профиль','+ Add profile')}</button>
   ${result.can_add===false&&!blocked?`<p class="muted small">${t('Клиент не поддерживает добавление именованных профилей.','This client cannot add named profiles.')}</p>`:''}
   ${items.length?`<p class="small">${portal()}</p>`:''}</section>
   <section id="profile-detail" tabindex="-1" aria-live="polite"></section></div>`;
  const detail=$('#profile-detail',root),add=$('#profile-add',root);
  const buttons=$$('[data-profile-id]',root);
  let picked=selected||items[0],editing=false;
  function show(item,focus=false){
   if(editing){
    const form=$('#profile-form',root);
    if(settingsEditors.get(form)?.changed()&&!window.confirm(uiText("Покинуть раздел и сбросить несохранённые изменения?")))return;
    settingsEditors.delete(form);
    editing=false;
    add.setAttribute('aria-expanded','false');
   }
   picked=item;
   buttons.forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.profileId===item?.id)));
   detail.innerHTML=item?details(item,active,blocked,result.previous_id):`<h2>${uiText("Подключение к сети")}</h2><p>${t('Для первого входа укажите сервер и имя роутера.','Enter the server and router name to sign in for the first time.')}</p>${portal()}`;
   const change=$('button[data-op]',detail);
   if(change)change.onclick=()=>plan(change.dataset.op,{id:item.id,revision:result.revision},undefined,{snapshot:()=>change.isConnected?picked?.id:null});
   if(focus&&matchMedia('(max-width: 860px)').matches)detail.focus();
  }
  show(picked);
  buttons.forEach((b,i)=>b.onclick=()=>show(items[i],true));
  add.onclick=()=>{
   if(editing||blocked)return;
   editing=true;
   buttons.forEach(b=>b.setAttribute('aria-pressed','false'));
   add.setAttribute('aria-expanded','true');
   detail.innerHTML=addForm(active);
   decorateFields(detail);
   const form=$('#profile-form',detail),inputs=form.elements;
   let revision=0;
   // Compare revisions for edited previews without serializing an enrollment key.
   const editor={snapshot:()=>form.isConnected?revision:-1,changed:()=>revision!==0};
   settingsEditors.set(form,editor);
   form.oninput=()=>{revision++};
   inputs.provider.onchange=()=>{
    inputs.server.disabled=inputs.provider.value!=='custom';
    inputs.server.closest('label').hidden=inputs.server.disabled;
   };
   $('#profile-cancel',detail).onclick=()=>{show(picked);if(!editing)add.focus()};
   form.onsubmit=event=>{
    event.preventDefault();
    const params=fields(form,['nickname','hostname','auth_key']);
    params.server=inputs.server.disabled?'https://controlplane.tailscale.com':inputs.server.value.trim();
    params.revision=result.revision;
    inputs.auth_key.value='';
    void plan('add_profile',params,undefined,editor);
   };
   inputs.nickname.focus();
  };
 }
 async function load(){
  const root=$('#profiles'),reload=$('#profiles-reload');
  if(!root||reload.disabled)return;
  if(hasDrafts()&&!window.confirm(uiText("Обновить данные и сбросить несохранённые изменения?")))return;
  settingsEditors.delete($('#profile-form',root));
  reload.disabled=true;
  root.setAttribute('aria-busy','true');
  root.innerHTML=`<p role="status">${uiText("Загрузка…")}</p>`;
  try{
   const result=await api('/api/profiles');
   if(!root.isConnected)return;
   if(result.supported===false){
    root.innerHTML=`<p class="note" role="status">${E(panelMessage(result.reason)||t('Этот клиент не поддерживает профили.','This client does not support profiles.'))}</p>${portal()}`;
   }else if(!result.supported||!Array.isArray(result.profiles)){
    throw Error(uiText("Роутер вернул неполный ответ. Проверьте соединение."));
   }else mount(root,result);
  }catch(error){
   if(root.isConnected)root.innerHTML=`<p class="note warn" role="alert">${E(error.message)}</p>${portal()}`;
  }finally{reload.disabled=false;root.setAttribute('aria-busy','false')}
 }
 function bind(){
  $('#profiles-reload').onclick=load;
  void load();
 }
 return {view,bind};
})();
