'use strict';

// Passive data shares the dashboard clock. The two active tests are opt-in.
const panelMonitor=(()=>{
 const t=(ru,en)=>panelLanguage==='en'?en:ru;
 const title=()=>uiText('Состояние сети');
 const ts=()=>data.tailscale;
 const peers=()=>ts().peers||[];
 const name=p=>p.HostName||p.DNSName||p.TailscaleIPs?.[0]||'—';
 const address=p=>p.TailscaleIPs?.[0]||'';
 const paths=['direct','derp','relay','idle','unknown','offline'];
 const labels=()=>({direct:t('Напрямую','Direct'),derp:'DERP',relay:'Peer Relay',idle:t('Без обмена','Idle'),unknown:t('Путь неизвестен','Unknown path'),offline:t('Не в сети','Offline')});
 function path(p){
  if(p.Online===false)return 'offline';
  if(p.Active!==true)return p.Online&&p.Active===false?'idle':'unknown';
  return p.CurAddr?'direct':p.PeerRelay?'relay':p.Relay?'derp':'unknown';
 }
 function pathLabel(p){return labels()[path(p)]}
 function groups(){
  const grouped=Object.fromEntries(paths.map(k=>[k,[]]));
  for(const p of peers())grouped[path(p)].push(p);
  return grouped;
 }
 let epoch='',generation=0,snapshot=null,passive=false,active=false,failed=false,checkError=false;
 let previouslyChecked=false;
 let lastRequest=-Infinity,tab='map',filter='',issuesOnly=false,selected='',samples=[],series=false,seriesId=0,probeError=false;
 const routing=()=>snapshot?.sample?.data?.routing;
 const routes=()=>routing()?.routes||[];
 // Count down from the router's timestamp even if the browser clock differs.
 const fresh=()=>snapshot?.checks?.at&&performance.now()<snapshot.expires;
 const results=()=>fresh()?snapshot.checks.data:null;
 const stamp=at=>at?new Date(at*1000).toLocaleTimeString(panelLocale):'—';
 const sections=()=>({map:t('Карта сети','Network map'),routes:t('Маршруты','Routes'),checks:t('Проверки','Checks'),history:t('История','History')});
 const tag=(str,kind='')=>`<span class="status-badge ${kind}">${E(str)}</span>`;
 const badges=()=>({ok:t('В порядке','OK'),warn:t('Проверить','Check'),unknown:t('Нет данных','Unknown'),unreachable:t('Нет пути','No path'),off:t('Выключено','Off'),na:t('Неприменимо','N/A')});
 const facts=['control4','control6','dns','magic','adguard','derp','mtu_state'];
 const conflicts=['local-overlap','overlay-overlap','duplicate','nested'];
 const hasIssue=r=>r.issues?.some(v=>conflicts.includes(v));
 function notices(){
  const warnings=[],self=ts().self||{};
  if(failed)warnings.push(t('Снимок сети недоступен. Обновите страницу.','Network snapshot unavailable. Refresh the page.'));
  if(ts().backend_state!=='Running'||!ts().online)warnings.push(t('Роутер не подтверждает подключение к сети Tailscale.','The router has not confirmed a Tailscale connection.'));
  const expiry=Date.parse(self.KeyExpiry);
  if(self.Expired||expiry>0&&expiry<=Date.now())warnings.push(t('Срок действия ключа роутера истёк. Войдите в сеть заново.','Router key expired. Sign in again.'));
  else if(expiry>0&&expiry-Date.now()<=14*86400000)warnings.push(t('Ключ роутера истекает ','Router key expires ')+date(expiry/1000));
  // One source on each overlay often means intentional redundancy.
  // Show those prefixes in Routes, not a double warning on the overview.
  const n=new Set(routes().filter(r=>r.issues?.includes('local-overlap')).map(r=>r.prefix)).size;
  if(ts().prefs?.RouteAll===true&&routes().some(r=>r.source==='peer'&&r.primary&&r.online&&r.installed===false&&!r.prefix.endsWith('/0')))
   warnings.push(t('Основная подсеть отсутствует в таблице 52. Проверьте приём маршрутов и интерфейс туннеля.','A primary subnet is missing from table 52. Check route acceptance and the tunnel interface.'));
  if(n)warnings.push(t('Пересечений с LAN — ','LAN overlaps — ')+n+t('. Сверьте источники во вкладке «Маршруты».','. Compare sources under Routes.'));
  if(routing()&&(!routing().complete||routing().truncated))warnings.push(t('Часть маршрутов недоступна. Список пересечений может быть неполным.','Some routes are unavailable. Overlap detection may be incomplete.'));
  if(checkError)warnings.push(t('Не удалось завершить проверку. Повторите позже.','Check failed. Try again later.'));
  const checks=results();
  const bad=facts.filter(k=>checks?.[k]==='warn'||(checks?.[k]==='unreachable'&&!['control4','control6'].some(f=>checks[f]==='ok'))).map(k=>checkNames()[k]);
  if(bad.length)warnings.push(t('Требуют внимания — ','Check ')+bad.join(', '));
  return warnings;
 }
 function summaryContent(){
  const set=groups(),warnings=notices();
  return `<span><strong>${title()}</strong><small>${t('В сети','Online')} ${peers().filter(p=>p.Online).length} ${t('из','of')} ${peers().length}</small></span>
   <span class="mon-counts">${paths.slice(0,3).map(k=>`<span>${labels()[k]} <b>${set[k].length}</b></span>`).join('')}</span>
   ${warnings.length?tag(t('Внимание · ','Attention · ')+warnings.length,'warn'):''}<span class="mon-more">${t('Подробнее','Details')} ›</span>
   ${warnings.length?`<small class="mon-attention">${E(warnings[0])}</small>`:''}`;
 }
 function summary(){return `<a id="mon-summary" href="#monitor">${summaryContent()}</a>`}
 function view(){
  return intro(title(),t('Состояние клиента и маршруты на этом роутере. Сетевые проверки запускаются вручную.','Client status and routes on this router. Network tests only run on request.'),
   `<button id="mon-save">${t('Скачать отчёт','Download report')}</button><button id="mon-run" class="primary">${t('Проверить сеть','Run checks')}</button>`)
   +`<div id="mon-notice" role="status"></div>
   <div class="mon-tabs" aria-label="${title()}">${Object.entries(sections()).map(([k,v])=>`<button type="button" data-mon="${k}">${v}</button>`).join('')}</div>
   <section id="mon-content"></section>
   <p class="mon-note">${t('В отчёте JSON только сводные показатели. Имена, IP-адреса, маршруты и ключи в него не входят.','The JSON report only includes summary statistics. Names, IPs, routes and keys are excluded.')}</p>`;
 }
 function networkMap(){
  const self=ts().self||{},set=groups(),metrics=snapshot?.sample?.data?.metrics;
  const byPath=k=>metrics?.paths?.find(p=>p.path===k);
  const total=n=>Number.isSafeInteger(n)&&n>=0?bytes(n):'—';
  return `<div class="mon-root"><span class="mon-indicator ${ts().online?'online':''}"></span><strong>${E(name(self))}</strong> <span>${E(address(self))}</span><small>${t('Этот роутер','This router')}</small></div>
   <div class="mon-branches">${paths.filter(k=>set[k].length||byPath(k)).map(k=>{
    const v=byPath(k),nodes=set[k];
    return `<section class="mon-branch"><div class="mon-group"><h2>${labels()[k]} <span>${nodes.length}</span></h2>
      ${v?`<small>${t('Приём','Received')} ${total(v.rx)} · ${t('Передача','Sent')} ${total(v.tx)}</small>`:''}</div>
      ${nodes.length?`<div class="mon-children">${nodes.map(p=>`<div class="mon-peer"><span class="mon-indicator ${p.Online?'online':''}"></span><div><b>${E(name(p))}</b><small>${E(address(p))}${k==='derp'?' · '+E(p.Relay):''}</small></div></div>`).join('')}</div>`:''}</section>`;
   }).join('')}</div>
   ${!peers().length?`<p>${t('Клиент не сообщил об устройствах сети.','The client reported no peers.')}</p>`:''}
   <p class="mon-note">${t('Способ соединения показан только для активного обмена.','Connection paths are shown only for active peers.')}
   ${metrics?.state==='ok'?t('Счётчики накоплены по всем устройствам для каждого пути. Снимок в ','Counters cover all devices on each path. Sampled at ')+stamp(snapshot.sample.at):t('Счётчики по путям недоступны.','Path counters unavailable.')}</p>`;
 }
 function routeNames(){
  return {'local-overlap':t('Пересечение с LAN','LAN overlap'),'overlay-overlap':t('Также в ZeroTier','Also in ZeroTier'),duplicate:t('Другой источник','Another source'),nested:t('Вложенная сеть','Nested subnet')};
 }
 function routeList(){
  const r=routing();
  if(!r)return pending();
  const names=new Map(peers().map(p=>[p.ID,name(p)]));
  const rows=routes().map(x=>{
   const via=x.source==='peer'?names.get(x.via)||x.via:x.source==='local'?x.via:t('Этот роутер','This router');
   const kernel=x.installed===true?t('Есть в таблице 52','In table 52'):x.installed===false?t('Нет в таблице 52','Absent in table 52'):t('Таблица 52 недоступна','Table 52 unavailable');
   const detail=x.source==='peer'?kernel:x.source==='advertised'?t('Одобрение неизвестно','Approval unknown'):'';
   const state=x.source==='local'?(x.online?t('Локальный','Local'):t('Нет связи','Link down')):x.source==='advertised'?t('Объявляется','Advertised'):
    !x.online?t('Не в сети','Offline'):x.primary?t('Основной','Primary'):t('Известен клиенту','Known to client');
   if(issuesOnly&&!hasIssue(x)||filter&&!(x.prefix+' '+via).toLowerCase().includes(filter.toLowerCase().trim()))return '';
   return `<div class="mon-row" role="row"><strong role="cell">${E(x.prefix)}</strong><span role="cell">${E(via)}</span><span role="cell">${state}${detail?`<small>${detail}</small>`:""}</span>
    <div role="cell">${(x.issues||[]).filter(k=>conflicts.includes(k)).map(k=>tag(routeNames()[k],k==='local-overlap'?'warn':'')).join(' ')||'—'}</div></div>`;
  }).filter(Boolean);
  const shared=new Set(routes().filter(x=>x.source==='peer'&&x.issues?.includes('overlay-overlap')).map(x=>x.prefix)).size;
  const sharedInfo=shared?t('Подсетей Tailscale с пересечениями в ZeroTier — ','Tailscale prefixes overlapping ZeroTier — ')+shared+t('. Сверьте приоритеты, если трафик идёт через другую сеть.','. Check route priorities if traffic takes an unexpected path.'):'';
  const accept=ts().prefs?.RouteAll;
  const mode=accept===true?t('Приём маршрутов включён','Accepting routes'):accept===false?t('Приём маршрутов выключен','Route acceptance is off'):t('Состояние приёма неизвестно','Route acceptance unknown');
  return `<p class="mon-note">${mode} · <a href="#routes">${uiText('Подсети и DNS')} ›</a></p>${sharedInfo?`<p class="mon-note">${sharedInfo}</p>`:''}<div role="table" aria-label="${sections().routes}"><div role="row" class="mon-row mon-heading">${[t('Подсеть','Subnet'),t('Источник','Source'),t('Статус','Status'),t('Пересечения','Overlaps')].map(v=>`<span role="columnheader">${v}</span>`).join('')}</div>${rows.join('')}</div>
    ${rows.length?'':`<p>${t('Нет подходящих маршрутов.','No matching routes.')}</p>`}
    <p class="mon-note">${t('Таблица 52 показывает, есть ли подсеть на интерфейсе Tailscale. Выбор пути из LAN зависит от правил доступа. Несколько источников могут служить резервом. Для вложенных сетей проверьте более точный маршрут.','Table 52 shows whether the Tailscale interface has the prefix. LAN traffic depends on access rules. Duplicate sources can provide redundancy. For nested networks, check the more specific route.')} ${t('Снимок в ','Sampled at ')}${stamp(snapshot.sample.at)}</p>
    <h2>${t('Другие сетевые службы','Other networking services')}</h2>
    ${(r.integrations||[]).map(integration).join('')}
    <p class="mon-note">${t('Наличие файлов или интерфейса не подтверждает работу службы или конфликт. Проверяем локальные маршруты, без изменения правил netfilter.','Files and interfaces alone cannot establish service health or conflicts. Local routes are inspected without changing netfilter rules.')}</p>`;
 }
 function integration(i){
  const names={xkeen:'XKeen',xkeenwebui:'XKeen WebUI',hydraroute:'HydraRoute',zerotier:'ZeroTier',neofit:'NeoFit'};
  const evidence={hook:t('Обработчик','Hook'),service:t('Служба','Service'),binary:t('Программа','Binary'),interface:t('Интерфейс','Interface'),route:t('Маршрут','Route')};
  const overlap=i.state==='overlap';
  return `<div class="mon-check"><strong>${E(names[i.id]||i.id)}</strong><span>${E((i.evidence||[]).map(v=>evidence[v]||v).join(' · ')||'—')}</span>
   ${tag(overlap?t('Есть пересечение','Overlap'):i.state==='detected'?t('Обнаружено','Detected'):badges().unknown)}</div>`;
 }

 function pending(){return `<p class="mon-note">${failed||!ts().monitor_epoch?t('Нет актуальных данных.','No current data.'):t('Получаем данные…','Loading…')}</p>`}
 const checkNames=()=>({control4:'Headscale · IPv4',control6:'Headscale · IPv6',dns:t('DNS роутера','Router DNS'),magic:'MagicDNS',adguard:'AdGuard Home',derp:'DERP',mtu_state:t('MTU интерфейса','Interface MTU')});
 const ms=n=>Number.isFinite(n)?n.toLocaleString(panelLocale,{maximumFractionDigits:2})+t(' мс',' ms'):'—';
 function hint(k,r){
  const v=r[k];
  if(k.startsWith('control')){
   if(v==='unreachable')return t('Роутер не смог выбрать доступный путь или исходный адрес для этого протокола.','The router could not use a route or source address for this protocol.');
   if(v==='na')return t('Нет адреса этого семейства или используется Tailscale Cloud.','No address in this family or using Tailscale Cloud.');
   if(v==='ok')return t('Сервер подтвердил готовность по HTTPS.','Server reported healthy over HTTPS.');
   if(r['https'+k.slice(-1)])return t('HTTPS отвечает, но /health не подтвердил готовность.','HTTPS responded, but /health did not confirm readiness.');
   return v==='warn'?t('Нет ответа по HTTPS. Проверьте маршрут и сертификат.','HTTPS failed. Check routing and certificate.'):t('Нужны адрес сервера HTTPS и ответ DNS.','Requires an HTTPS control server and DNS resolution.');
  }
  if(k==='dns')return v==='warn'?t('Имя сервера не разрешается. Проверьте DNS роутера.','Cannot resolve the control server. Check router DNS.'):t('Разрешение имени сервера управления.','Resolution of the control server name.');
  if(k==='magic')return t('Запрос адреса этого устройства через Tailscale.','Lookup of this device through Tailscale.');
  if(k==='adguard')return (v==='ok'?t('Локальный процесс запущен. ','Local process is running. '):'')+
   (r.adguard_configured?t('В настройках есть публичный DNS AdGuard. ','Public AdGuard DNS is configured. '):'')+t('Фильтрация не проверялась.','Filtering was not tested.');
  if(k==='derp')return r.regions?.length?t('Задержка до регионов по netcheck.','Region latency from netcheck.'):t('Клиент не сообщил задержку до регионов.','No region timings reported.');
  return (r.mtu>0?r.mtu+t(' байт. ',' bytes. '):'')+(v==='warn'?t('Меньше 1280 байт. Проверьте настройки IPv6.','Below 1280 bytes. Check IPv6 settings.'):t('Размер пакета на интерфейсе, без измерения всего пути.','Interface packet size, not end-to-end path MTU.'));
 }
 function checks(){
  const r=results();
  if(!epoch)return `<p>${t('Нет связи с клиентом. Обновите состояние роутера.','Client unavailable. Refresh the router status.')}</p>`;
  if(!r)return `<p>${active?t('Проверяем доступность сервера и ретрансляторов…','Checking server and relay reachability…'):previouslyChecked&&!checkError?t('Проверка устарела. Нажмите «Проверить сеть».','Results expired. Run the checks again.'):t('Нажмите «Проверить сеть», чтобы получить результаты.','Select Run checks to see results.')}</p>
   <p class="mon-note">${t('Роутер проверит адрес сервера по IPv4 и IPv6, DNS, MagicDNS, AdGuard Home, регионы DERP и MTU интерфейса.','Checks the control server over IPv4 and IPv6, DNS, MagicDNS, AdGuard Home, DERP regions and interface MTU.')}</p>`;
  return `<p class="mon-note">${t('Последняя проверка','Last check')} · ${date(snapshot.checks.at)} · ${t('Результат действителен 5 минут.','Valid for 5 minutes.')}</p>`+
   facts.map(k=>`<div class="mon-check"><strong>${checkNames()[k]}</strong><span>${E(hint(k,r))}</span>${tag(badges()[r[k]]||badges().unknown,r[k]==='ok'?'good':r[k]==='warn'?'warn':'')}</div>`).join('')+
   (r.regions?.length?`<h2>${t('Регионы DERP','DERP regions')}</h2><div class="mon-regions">${r.regions.map(x=>`<span>#${E(x.code)} <b>${ms(x.ms)}</b></span>`).join('')}</div>
    <p class="mon-note">${t('Показаны только регионы с замером. Это не проверка передачи данных через DERP.','Only measured regions are shown. Data forwarding through DERP was not tested.')}</p>`:'');
 }

 const targets=()=>peers().filter(p=>p.Online&&p.ID&&address(p));
 function stop(){seriesId++;series=false}
 function selectPeer(id){
  stop();
  selected=id;
  samples=[];
  probeError=false;
 }
 function latency(){
  const probes=samples.filter(v=>v.ms!==null);
  const lost=samples.length-probes.length;
  const max=Math.max(1,...probes.map(v=>v.ms));
  const stats=samples.length?`<p>${t('Ответы','Replies')} <b>${probes.length} / ${samples.length}</b> · ${t('Без ответа','Unanswered')} <b>${Math.round(100*lost/samples.length)}%</b> · ${t('Среднее','Average')} <b>${ms(probes.reduce((n,x)=>n+x.ms,0)/probes.length)}</b></p>
  <div class="mon-plot" role="list" aria-label="ICMP">${samples.map(x=>{
    const alt=stamp(x.at)+' · '+(x.ms===null?t('Без ответа','No reply'):ms(x.ms));
    return `<div role="listitem" title="${alt}" aria-label="${alt}" class="${x.ms===null?'lost':''}"><progress max="${max}" value="${x.ms===null?max:Math.max(max*.04,x.ms)}"></progress></div>`;
  }).join('')}</div>
  <small>${stamp(samples[0].at)} – ${stamp(samples.at(-1).at)} · ${t('Последний замер','Latest sample')} ${ms(samples.at(-1).ms)}</small>`:'';
  return stats+(probeError?`<p class="mon-attention">${t('Замер недоступен. Пропущенные пробы в расчёт не входят.','Measurement unavailable. Skipped probes are excluded.')}</p>`:'');
 }
 async function measure(){
  if(series){stop();paint();return}
  const p=targets().find(x=>x.ID===selected);
  if(!epoch||!p||active||!session.authenticated)return;
  series=true;probeError=false;
  const run=++seriesId,target=address(p);
  paint();
  for(let n=0;n<5;n++){
   if(run!==seriesId)return;
   try{
    const reply=await api('/api/client-tools',{kind:'icmp',id:p.ID,target});
    if(run!==seriesId)return;
    const value=reply.ICMP;
    const ok=value?.state==='ok'&&Number.isFinite(value.ms)&&value.ms>=0;
    if(reply.state!=='ok'||reply.target!==target||(!ok&&value?.state!=='no-reply'))throw Error();
    samples.push({at:Math.floor(Date.now()/1000),ms:ok?value.ms:null});
    samples=samples.slice(-30);
    paint();
   }catch{
    if(run!==seriesId)return;
    probeError=true;break;
   }
   if(n<4)await new Promise(resolve=>setTimeout(resolve,1000));
  }
  if(run===seriesId){series=false;paint()}
 }

 // Export only explicitly allowed aggregates, never the API response.
 function report(){
  const set=groups(),r=results(),safe=n=>Number.isFinite(n)&&n>=0?n:null;
  const pathsData=snapshot?.sample?.data?.metrics?.paths||[];
  const measured=samples.filter(x=>x.ms!==null);
  return {
   schema:1,
   peers:Object.fromEntries(paths.map(k=>[k,set[k].length])),
   bytes:snapshot?Object.fromEntries(paths.slice(0,3).map(k=>{
    const v=pathsData.find(x=>x.path===k);
    return [k,{rx:safe(v?.rx),tx:safe(v?.tx)}];
   })):null,
   routes:routing()?{complete:routing().complete===true,entries:routes().length,
    flagged:routes().filter(hasIssue).length,installed_entries:routes().filter(x=>x.installed===true).length,...Object.fromEntries(conflicts.map(k=>[k,routes().filter(x=>x.issues?.includes(k)).length]))}:null,
   checks:r?{...Object.fromEntries(facts.map(k=>[k,Object.hasOwn(badges(),r[k])?r[k]:'unknown'])),
    mtu:safe(r.mtu)||null,derp_ms:(r.regions||[]).map(x=>safe(x.ms))}:null,
   icmp:samples.length?{samples:samples.length,unanswered:samples.length-measured.length,ms:measured.map(x=>x.ms)}:null
  };
 }
 function download(){
  const a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([JSON.stringify(report(),null,2)],{type:'application/json'}));
  a.download='tailscalekeen-network.json';
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),30000);
 }

 function frame(){
  const root=$('#mon-content');
  if(!root)return;
  for(const b of $$('[data-mon]'))b.setAttribute('aria-pressed',String(tab===b.dataset.mon));
  root.dataset.section=tab;
  if(tab==='routes'){
   root.innerHTML=`<div class="mon-controls"><input type="search" id="mon-filter" aria-label="${t('Поиск маршрута','Find route')}" placeholder="${t('Подсеть или устройство','Subnet or device')}" value="${E(filter)}">
     <label><input type="checkbox" id="mon-overlap" ${issuesOnly?'checked':''}> ${t('Только пересечения','Overlaps only')}</label></div><div id="mon-body"></div>`;
   $('#mon-filter').oninput=e=>{filter=e.target.value;paint()};
   $('#mon-overlap').onchange=e=>{issuesOnly=e.target.checked;paint()};
  }else if(tab==='history'){
   root.innerHTML=`${trafficView()}<h2>${t('Задержка и ответы ICMP','Latency and ICMP replies')}</h2>
    <div class="mon-controls"><select id="mon-target" aria-label="${t('Устройство','Device')}"></select>
     <button id="mon-measure"></button></div><div id="mon-body" role="status"></div>
    <p class="mon-note">${t('Серия из 5 запросов. Последние 30 проб хранятся во вкладке до смены устройства. Отсутствие ответа может означать фильтрацию ICMP.','Five requests per run. This tab keeps the last 30 probes until you switch devices. Unanswered requests may reflect ICMP filtering.')}</p>`;
   $('#mon-target').onchange=e=>{selectPeer(e.target.value);paint()};
   $('#mon-measure').onclick=measure;
  }else{
   root.innerHTML='<div id="mon-body"></div>';
   if(tab==='map')root.insertAdjacentHTML('beforeend',`<a href="#peers">${t('Открыть таблицу клиентов','Open client table')} ›</a>`);
  }
 }
 function syncTargets(){
  const menu=$('#mon-target'),btn=$('#mon-measure'),list=targets();
  if(!list.some(p=>p.ID===selected))selectPeer(list[0]?.ID||'');
  const html=list.map(p=>`<option value="${E(p.ID)}">${E(name(p))} · ${E(address(p))}</option>`).join('')||
   `<option value="">${t('Нет доступных устройств','No online devices')}</option>`;
  replace(menu,html);
  menu.value=selected;
  menu.disabled=series||!list.length;
  btn.textContent=series?t('Остановить','Stop'):t('Проверить задержку','Measure latency');
  btn.disabled=!epoch||!selected||active||ts().backend_state!=='Running';
 }
 const painted=new WeakMap();
 function replace(el,html){
  if(el&&painted.get(el)!==html){el.innerHTML=html;painted.set(el,html)}
 }
 function paint(){
  if(!data||!session.authenticated)return;
  if(page==='overview'){replace($('#mon-summary'),summaryContent());return}
  if(page!=='monitor'||!$('#mon-content'))return;
  const b=$('#mon-run');
  b.disabled=active||series||!epoch;
  b.textContent=active?t('Идёт проверка…','Checking…'):t('Проверить сеть','Run checks');
  $('#mon-save').disabled=active||!snapshot;
  const w=notices();
  replace($('#mon-notice'),w.length?`<ul>${w.map(x=>`<li>${E(x)}</li>`).join('')}</ul>`:'');
  if(tab==='history')syncTargets();
  replace($('#mon-body'),({map:networkMap,routes:routeList,history:latency,checks})[tab]());
 }
 function switchTab(next){
  if(next!==tab){stop();tab=next;frame()}
  paint();
 }
 async function collect(manual){
  if(active||!session.authenticated||!data||(!manual&&(passive||performance.now()-lastRequest<20000)))return;
  const gen=generation;
  if(manual){active=true;checkError=false;switchTab('checks')}
  else passive=true;
  lastRequest=performance.now();
  try{
   const next=manual?await api('/api/monitor/check',{}):await api('/api/monitor');
   if(gen!==generation||!session.authenticated)return;
   if(!next?.sample?.data||next.epoch!==ts().monitor_epoch)throw Error();
   if(!manual&&active)return;
   if(!snapshot||next.sample.at>=snapshot.sample.at||manual){
    if(!manual&&fresh()&&(!next.checks||next.checks.at<snapshot.checks.at)){
     next.checks=snapshot.checks;next.expires=snapshot.expires;
    }else if(next.checks){
     previouslyChecked=true;
     const age=(next.server_time??Date.now()/1000)-next.checks.at;
     next.expires=performance.now()+Math.max(0,300-Math.max(0,age))*1000;
    }
    snapshot=next;failed=false;
   }
   if(manual&&!next.checks)checkError=true;
  }catch{
   if(gen!==generation)return;
   if(manual){checkError=true;if(snapshot)snapshot.checks=null}
   else if(!active){failed=true;snapshot=null}
  }finally{
   if(gen===generation){
    if(manual)active=false;else passive=false;
    paint();
   }
  }
 }
 function tick(){
  if(!data||!session.authenticated||!['monitor','overview'].includes(page))return;
  paint();
  if(epoch&&!document.hidden)void collect(false);
 }
 function mount(){
  if(page!=='monitor')stop();
  else{
   $('#mon-run').onclick=()=>void collect(true);
   $('#mon-save').onclick=download;
   for(const b of $$('[data-mon]'))b.onclick=()=>switchTab(b.dataset.mon);
   frame();
  }
  tick();
 }
 function reset(){
  generation++;epoch='';snapshot=null;active=passive=failed=checkError=false;
  lastRequest=-Infinity;previouslyChecked=false;filter='';issuesOnly=false;tab='map';selectPeer('');
 }
 function observe(dashboard){
  const next=dashboard.tailscale.monitor_epoch||'';
  if(epoch!==next){
   reset();resetTraffic();epoch=next;
   if(page==='monitor'&&$('#mon-content'))frame();
  }
 }
 function unavailable(){
  reset();resetTraffic();failed=true;
  if(page==='monitor'&&$('#mon-content'))frame();
  paint();
 }
 document.addEventListener('visibilitychange',()=>{if(document.hidden&&series){stop();paint()}});
 return {summary,view,pathLabel,observe,mount,tick,reset,unavailable};
})();
