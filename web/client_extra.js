'use strict';

// Keep the existing diagnostic job form; add inline checks that don't persist
// names and network responses in job history. All requests are user initiated.
const clientTools = (() => {
 const t=(ru,en)=>panelLanguage==='en'?en:ru;
 const words=()=>({
  offline:t('Подключите роутер к Tailscale.','Connect the router to Tailscale.'),
  unsupported:t('Клиент не вернул данные для этой проверки.','The client did not return data for this test.'),
  'no-reply':uiText("Нет ответа"),
  skipped:t('Закончилось время проверки. Запустите этот тест отдельно.','Time limit reached. Run this test separately.'),
  'no-magic':t('Нет имени в активном домене MagicDNS','No name in the active MagicDNS domain'),
  'not-found':t('Имя не найдено','Name not found'),
  empty:t('Записи нет','No record'),
  failed:t('Ошибка DNS','DNS error'),
  'no-suggestion':t('Нет подходящих узлов','No eligible nodes')
 });
 const state=r=>words()[r?.state]||words().unsupported;
 const values=items=>items?.length?items.map(E).join('<br>'):'—';
 const onOff=on=>on?t('Включено','Enabled'):t('Выключено','Disabled');
 const help=(text,bad=false)=>`<p class="note${bad?' warn':''}">${E(text)}</p>`;
 const extraModes=()=>({
  summary:t('Полная проверка устройства','Full device check'),
  icmp:t('ICMP через туннель','ICMP through tunnel'),
  peerapi:t('Служба PeerAPI','PeerAPI service'),
  a:'MagicDNS · A (IPv4)',
  aaaa:'MagicDNS · AAAA (IPv6)'
 });

 function view(){
  return `<section class="surface" id="client-dns">
   <div class="section-heading"><h2>DNS ${t('и','and')} MagicDNS</h2>
   <div class="actions"><button type="button" id="client-dns-check">${t('Показать настройки DNS','Show DNS settings')}</button>
   <a href="#routes">${uiText("Подсети и DNS")}</a></div></div>
   <p class="muted small">${t('Серверы DNS, домены поиска и правила для отдельных доменов на этом роутере.','DNS servers, search domains and domain-specific rules on this router.')}</p>
   <div id="client-dns-state" role="status"></div>
  </section>`;
 }
 function dnsReport(d){
  if(d.state!=='ok')return help(state(d),true);
  const routes=d.split||[], servers=d.resolvers;
  const left=[
   [t('Приём DNS','Accept DNS'),onOff(d.accept_dns)],['MagicDNS',onOff(d.magic)],
   [t('Домен сети','Network domain'),E(d.suffix||'—')],
   [t('Имя роутера','Router name'),E(d.name||'—')],
   [t('Домены поиска','Search domains'),values(d.search)]
  ];
  const right=[
   [t('Серверы сети','Tailnet resolvers'),servers?.length?values(servers):t('Не заданы','Not specified')],
   [t('Резервные DNS','Fallback DNS'),values(d.fallback)],
   [t('Системные DNS','System DNS'),values(d.system)],
   [t('Домены для TLS','TLS domains'),values(d.certs)]
  ];
  const details=routes.length?`<details><summary>${t('Правила DNS по доменам','Split DNS rules')} · ${routes.length}/${d.split_count}</summary>
   ${pairs(routes.map(r=>[r.domain,r.internal?t('Встроенный DNS Tailscale','Built-in Tailscale DNS'):values(r.resolvers)]))}</details>`:'';
  return `<div class="split"><div>${pairs(left)}</div><div>${pairs(right)}</div></div>${details}`+
   (d.accept_dns?'':help(t('Роутер не принимает настройки DNS сети. Запросы в разделе проверки устройств идут через внутренний DNS Tailscale.','The router does not accept tailnet DNS settings. Device tests query the internal Tailscale resolver.')));
 }
 function pingValue(r){
  if(r.state!=='ok')return E(state(r));
  const path={direct:uiText("Прямое"),derp:'DERP '+Number(r.region),relay:'Peer Relay'}[r.path];
  const ms=Number(r.ms).toLocaleString(panelLocale,{maximumFractionDigits:2});
  return `${path?E(path)+' · ':''}${E(ms)} ${t('мс','ms')}`;
 }
 function answerValue(r){
  if(r.state!=='ok')return E(state(r));
  const badge=r.matches?t('Адрес совпадает','Address matches'):t('Другой адрес','Different address');
  return `${values(r.answers)}<br><small class="muted">TTL ${Number(r.ttl)} ${t('с','s')}</small> <span class="status-badge ${r.matches?'good':'warn'}">${badge}</span>`;
 }
 function deviceReport(d){
  if(d.state!=='ok')return help(state(d),true);
  const rows=[[t('Проверен адрес','Tested address'),E(d.target)]];
  for(const [key,name] of [['disco',t('Путь до узла','Connection path')],['TSMP','TSMP'],['ICMP','ICMP'],['peerapi','PeerAPI']]){
   if(d[key])rows.push([name,pingValue(d[key])]);
  }
  if(d.host)rows.push(['MagicDNS',E(d.host)]);
  for(const rr of ['A','AAAA'])if(d[rr])rows.push([rr,answerValue(d[rr])]);
  return pairs(rows);
 }

 async function check(output,inputs,request,format){
  if(!output.isConnected||output.getAttribute('aria-busy')==='true')return;
  const owner=session;
  const enabled=inputs.filter(el=>!el.disabled);
  for(const el of enabled)el.disabled=true;
  output.setAttribute('aria-busy','true');
  output.textContent=uiText("Проверяю…");
  try{
   const result=await api('/api/client-tools',request);
   if(output.isConnected&&owner===session&&session.authenticated)output.innerHTML=format(result);
  }catch(err){
   if(output.isConnected&&owner===session)output.textContent=err.message;
  }finally{
   output.setAttribute('aria-busy','false');
   for(const el of enabled)el.disabled=false;
  }
 }

 function bindPeer(form){
  if(!form||form.dataset.clientTools)return;
  form.dataset.clientTools='true';
  const modes=extraModes(),kind=form.elements.kind,target=form.elements.target;
  const submit=$('button[type=submit]',form), previous=form.onsubmit;
  const peers=new Map(data.tailscale.peers.map(p=>[address(p),String(p.ID??'')]));
  for(const [value,name] of Object.entries(modes))kind.add(new Option(name,value));
  const out=document.createElement('div');
  out.id='client-peer-state';
  out.setAttribute('role','status');
  form.after(out);
  const note=out.nextElementSibling;
  const initial=note?.classList.contains('note')?note.textContent:'';
  const hints={
   summary:t('Проверяет путь, туннель, ответы ICMP, службу PeerAPI и адреса MagicDNS. Проверка может занять до 40 секунд.','Checks the path, tunnel, ICMP, PeerAPI and MagicDNS addresses. Allow up to 40 seconds.'),
   icmp:t('Удалённое устройство может блокировать ICMP даже при работающем VPN.','The remote device may block ICMP even when the VPN works.'),
   peerapi:t('Проверяет ответ встроенной службы Tailscale на выбранном устройстве.','Checks the built-in Tailscale service on the selected device.'),
   dns:t('Сравнивает ответ внутреннего DNS Tailscale с адресами выбранного устройства.','Compares the internal Tailscale DNS answer with the addresses of the selected device.')
  };
  form.addEventListener('change',()=>{
   out.replaceChildren();
   if(initial)note.textContent=hints[kind.value]||(kind.value==='a'||kind.value==='aaaa'?hints.dns:initial);
  });
  form.onsubmit=e=>{
   if(!Object.hasOwn(modes,kind.value))return previous?.call(form,e);
   e.preventDefault();
   const id=peers.get(target.value);
   if(!id){out.textContent=uiText("Выберите известный узел сети");return}
   void check(out,[kind,target,submit],{kind:kind.value,id,target:target.value},deviceReport);
  };
 }

 function bindExit(){
  const initial=$('#main [data-exit=""]')?.closest('.node-choice');
  if(!initial||$('#client-suggest')||!data.tailscale.peers.some(p=>p.Online&&p.ExitNodeOption))return;
  const group=document.createElement('div');
  group.id='client-suggest';
  group.innerHTML=`<button type="button" class="text-link">${t('Рекомендовать выходной узел','Suggest an exit node')}</button>
   <div role="status"></div>`;
  initial.before(group);
  const button=$('button',group), out=$('[role=status]',group);
  button.onclick=()=>check(out,[button],{kind:'suggest'},r=>{
   const peer=data.tailscale.peers.find(p=>p.Online&&p.ExitNodeOption&&String(p.ID)===r.id);
   if(r.state!=='ok'||!peer)return help(t('Tailscale не предложил узел. Выберите его из списка вручную.','No Tailscale recommendation. Select an exit node from the list.'));
   const selected=String(data.tailscale.prefs.ExitNodeID)===r.id;
   return `<div class="note">${t('Рекомендация Tailscale','Tailscale recommendation')}<br>
    <strong>${E(peer.HostName||peer.DNSName)} · ${E(address(peer))}</strong>
    ${selected?uiText("Выбрано"):`<button type="button" class="text-link" data-suggestion="${E(r.id)}">${uiText("Выбрать")}</button>`}
   </div>`;
  });
  out.onclick=e=>{
   const id=e.target.closest('[data-suggestion]')?.dataset.suggestion;
   if(id)$$('#main [data-exit]').find(el=>el.dataset.exit===id&&!el.disabled)?.click();
  };
 }

 function bind(){
  if(page==='exit')bindExit();
  if(page!=='diagnostics')return;
  bindPeer($('#ping-form'));
  const button=$('#client-dns-check'),out=$('#client-dns-state');
  if(button&&out)button.onclick=()=>check(out,[button],{kind:'dns'},dnsReport);
 }
 return {view,bind};
})();

function clientToolsView(){return clientTools.view()}
function bindClientTools(){clientTools.bind()}
