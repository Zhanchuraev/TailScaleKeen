'use strict';

// Index only fixed destinations. Never send queries or index user / network data.
function initSettingsSearch(){
 const dialog=$('#settings-search'),input=$('#settings-search-input'),list=$('#settings-search-results');
 const open=$('#settings-search-open'),close=$('#settings-search-close'),status=$('#settings-search-status');
 const normalize=text=>text.toLowerCase().replace(/ё/g,'е').replace(/[^\p{L}\p{N}]+/gu,' ').trim();
 // First six are shortcuts when the query is empty. Optional controls may be
 // unavailable in the current client; the page heading is always a safe fallback.
 const entries=[
  ['routes','#dns-form','DNS и доступ','magicdns accept dns днс'],
  ['exit','#exit-chooser','Выход через другое устройство','vpn выбрать',['exit node','выходной узел']],
  ['lan-access','#lan-access-form','Доступ устройств','lan сегменты клиенты правила политики access policies'],
  ['serve','[data-serve-tab="router"]','Порты и сервисы','tailscale serve services проброс портов http https tcp nginx'],
  ['system','#account-form','Учётная запись панели','пароль пароля смена логин пользователь password user login reset'],
  ['system','#panel-update-heading-card','Обновление панели','версия webui update version tailscalekeen'],
  ['system','#client-updates','Обновление клиента','версия tailscale version update клиент'],
  ['system','#panel-port-form','Порт панели','смена порт доступа webui port'],
  ['system','#connect-form','Подключение к сети','login server headscale сервер управления подключить авторизация регистрация ключ'],
  ['system','[name=hostname]','Имя устройства','hostname rename имя роутера'],
  ['system','[name=netfilter]','Интеграция firewall','netfilter iptables брандмауэр межсетевой экран'],
  ['system','[name=ssh]','Tailscale SSH','терминал'],
  ['system','[name=webclient]','Встроенный веб-клиент','web client webclient'],
  ['system','#purge-plan','Полное удаление','purge uninstall удалить клиент панель'],
  ['profiles','h1','Профили подключения','headscale переключение сети profile switch account'],
  ['routes','#routes-form','Маршруты подсетей','advertise routes subnet опубликовать раздача подсети маршрутов'],
  ['routes','[name=accept_routes]','Принимать маршруты','accept routes приём маршрутов других устройств'],
  ['xkeen','h1','XKeen','xray икскин хкин'],
  ['xkeen','#public-routes','Раздавать маршруты','public routes advertise публикация внешние адреса домены публичные маршруты'],
  ['xkeen','#public-services','Сервисы XKeen','xray xkeen адреса шаблоны домены services geosite preset domain'],
  ['xkeen','#manual-list','Свои адреса и домены','xray xkeen ipv4 manual domains'],
  ['xkeen','#service-options','Дополнительные настройки','xkeen исключения лимит объединять соседние адреса exclusions limit compact merge'],
  ['xkeen','#public-xkeen','Раздавать маршруты XKeen','xray xkeen импорт автообновление import domains advertise'],
  ['xkeen','#xkeen-receive','Принимать маршруты XKeen','xray xkeen источник устройство lan peer source accept'],
  ['routes','#egress-section','Выход для внешних адресов','xkeen провайдер policy выход публичных маршрутов'],
  ['routes','[name=snat]','SNAT для маршрутов подсетей','masquerade nat подмена адреса'],
  ['routes','[name=stateful]','Фильтрация перенаправленных соединений','stateful filtering'],
  ['routes','[name=shields_up]','Блокировать входящие подключения','shields up блокировка'],
  ['routing','h1','Карта маршрутов','подсети конфликты пересечения routes subnets conflicts'],
  ['exit','#exit-failover','Резервный выход','exit node backup failover интернет проверка переключение резервный узел check internet'],
  ['exit','#device-egress-toggle','Выход для устройств','exit node lan устройства клиенты политика подключений через tailscale policies router clients mac'],
  ['exit','#site-routes-toggle','Маршруты сайтов','app connector dns fqdn domains sites exit node домены сайты маршрутизация по именам'],
  ['exit','#advertise-form','Этот роутер — Exit node','раздача раздавать интернет выходной узел advertise'],
  ['exit','[name=allow_lan]','Доступ к своей LAN при использовании внешнего Exit node','allow lan локальная сеть'],
  ['exit','#egress-section','Через что раздавать интернет','egress политика провайдер xkeen rules прокси правила'],
  ['peers','#router-clients-tab','Клиенты роутера','пробуждение по сети wake on lan wake-on-lan wol разбудить компьютер включить пк lan mac локальные устройства router clients'],
  ['peers','#peer-search','Клиенты','устройства peers devices ip адреса'],
  ['files','#drop-title','Входящие','taildrop папка файлы получить download inbox'],
  ['files','#drop-send-title','Отправить файл','taildrop передача файлов send upload'],
  ['native','h1','Подключение Keenetic','opkgtun opkgtun0 туннель tunnel интерфейс netcraze'],
  ['awg','h1','AmneziaWG','awg 3.1 wireguard профиль'],
  ['monitor','h1','Состояние сети','мониторинг задержка потери доступность latency loss'],
  ['overview','h1','Системный монитор','обзор статус трафик скорость traffic status dashboard'],
  ['diagnostics','#ping-form','Проверка устройства','ping пинг связь'],
  ['diagnostics','[data-diag=netcheck]','Соединение и DERP','netcheck nat udp relay ретранслятор'],
  ['diagnostics','[data-diag=routes]','Правила маршрутизации','таблица маршрутов rules routing'],
  ['diagnostics','#client-dns','Проверка DNS','magicdns resolver диагностика'],
  ['diagnostics','#check-health','Состояние панели и клиента','отчёт диагностика health report'],
  ['diagnostics','#policy-hook','Обновление правил сети','обработчик 95 исправить восстановить откат задержки netfilter s07 restart exit node policy hook repair restore'],
  ['logs','#log-kind','Журналы','лог логи события ошибки audit logs events'],
  ['backups','h1','Резервные копии','импорт экспорт восстановить восстановление бэкап backup restore import export'],
  ['appearance','#theme-mode','Настройки интерфейса','цвет оформление тема тёмная светлая язык перезагрузка роутера консоль журнал dark light theme language reboot restart rci cli']
 ].map(([page,selector,ru,keywords,aliases=[]])=>{
  const label=uiText(ru),section=pages[page]||uiText('Настройки интерфейса');
  const title=normalize([ru,enMessages[ru],...aliases].join(' '));
  return {page,selector,label,section,title,aliases,terms:normalize(title+' '+section+' '+keywords)};
 });
 let matches=[],active=-1,pending=null;
 function select(i){
  if(!matches.length)return;
  if(active>=0)list.children[active].setAttribute('aria-selected','false');
  active=(i+matches.length)%matches.length;
  const row=list.children[active];
  row.setAttribute('aria-selected','true');
  input.setAttribute('aria-activedescendant',row.id);
  row.scrollIntoView({block:'nearest'});
 }
 function update(){
  const q=normalize(input.value),words=q.split(' ');
  const rank=item=>normalize(item.label)===q||item.aliases.includes(q)?0:item.title.includes(q)?1:2;
  matches=q?entries.filter(item=>words.every(w=>item.terms.includes(w))).sort((a,b)=>rank(a)-rank(b)):entries.slice(0,6);
  active=-1;
  input.removeAttribute('aria-activedescendant');
  status.textContent=!q?uiText("Популярные настройки"):matches.length?uiText("Найдено настроек")+' · '+matches.length:uiText("Ничего не найдено. Попробуйте другое название.");
  list.replaceChildren(...matches.map((item,i)=>{
   const row=document.createElement('button');
   row.id='search-item-'+i;
   row.type='button';
   row.tabIndex=-1;
   row.setAttribute('role','option');
   row.setAttribute('aria-selected','false');
   row.dataset.page=item.page;
   row.innerHTML='<span>'+E(item.label)+'</span>'+(item.section===item.label?'':'<small>'+E(item.section)+'</small>')+icon('arrow');
   row.onclick=()=>choose(item);
   return row;
  }));
  list.scrollTop=0;
  select(0);
 }
 function focusTarget(item){
  if(item.page==='peers'&&item.selector==='#router-clients-tab')$('#router-clients-tab')?.click();
  if(item.page==='peers'&&item.selector==='#peer-search')$('#tailscale-clients-tab')?.click();
  if(item.page==='xkeen')$(item.selector==='#xkeen-receive'?'#xkeen-to-receive':'#xkeen-to-share')?.click();
  const main=$('#main'),content=$('#public-content',main);
  if(['#public-services','#public-xkeen','#manual-list','#service-options'].includes(item.selector)&&content?.getAttribute('aria-busy')==='true'){
   const active=document.activeElement;
   content.ready?.then(()=>{
    if(content.isConnected&&active===document.activeElement&&content.getAttribute('aria-busy')==='false')focusTarget(item);
   });
   return;
  }
  let target=$(item.selector,main)||$('h1',main)||main;
  if(item.page==='xkeen'){
   if(target.closest('[hidden]'))target=$('#public-routes-form [name=source]',main)||$('h1',main);
   const fold=target.closest('details');
   if(fold)fold.open=true;
  }
  const block=target.closest('label,.node-choice')||target;
  if(!block.matches('button,input,select,textarea,a[href],[tabindex]'))block.tabIndex=-1;
  block.focus({preventScroll:true});
  block.scrollIntoView({block:'center'});
  block.classList.add('search-target');
  setTimeout(()=>block.classList.remove('search-target'),2000);
 }
 function choose(item){
  if(!item||!session.authenticated||!data)return;
  dialog.close();
  if(item.page==='appearance'){$('#theme').click();return}
  if(item.page===page){focusTarget(item);return}
  // Use the ordinary hashchange handler, including its unsaved changes prompt.
  pending=item;
  location.hash=item.page;
 }
 function show(){
  if(!session.authenticated||!data||$('#app').hidden||$('dialog[open]'))return;
  mobileMenu(false);
  input.value='';
  dialog.showModal();
  update();
  input.focus();
 }
 open.innerHTML=icon('search');
 close.innerHTML=icon('close');
 open.onclick=show;
 close.onclick=()=>dialog.close();
 dialog.onclose=()=>{
  if(dialog.open)return;
  input.value='';
  input.removeAttribute('aria-activedescendant');
  list.replaceChildren();
  status.textContent='';
 };
 input.oninput=update;
 input.onkeydown=e=>{
  if(e.isComposing)return;
  if(e.key==='ArrowDown'||e.key==='ArrowUp'){
   e.preventDefault();select(active+(e.key==='ArrowDown'?1:-1));
  }else if(e.key==='Enter'){e.preventDefault();choose(matches[active])}
 };
 document.addEventListener('keydown',e=>{
  if(!(e.ctrlKey||e.metaKey)||e.altKey||e.shiftKey||e.repeat||e.code!=='KeyK')return;
  if(e.target.isContentEditable||e.target.closest('input,textarea,select')||$('dialog[open]')||!session.authenticated||!data)return;
  e.preventDefault();show();
 });
 return {focusTarget,takeTarget(){const item=pending;pending=null;return item}};
}
