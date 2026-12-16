'use strict';

// Go renders the map and both previews. The browser only keeps drafts in the
// current view and connects a reviewed preview to the panel's normal plan.
const routeMap=(()=>{
 const view=()=>intro(uiText("Карта маршрутов"),uiText("Проверьте, через какие узлы доступны подсети и где пересекаются адреса."),
  `<button id="routing-reload" type="button">${uiText("Обновить")}</button>`)+'<div id="routing"></div>';
 const read=form=>new URLSearchParams(new FormData(form)).toString();
 function bind(){
  const root=$('#routing'),reload=$('#routing-reload'),owner=session;
  const message=document.createElement('p');
  message.tabIndex=-1;
  message.setAttribute('role','status');
  let serial=0;
  function invalidate(){
   serial++;
   $('#routing-result',root)?.remove();
   message.closest('form')?.removeAttribute('aria-describedby');
   message.remove();
   reload.disabled=false;
   root.removeAttribute('aria-busy');
  }
  function filter(){
   const query=$('#routing-filter',root)?.value.trim().toLowerCase();
   const rows=$$('[data-prefix]',root);
   for(const row of rows)row.hidden=!!query&&!row.textContent.toLowerCase().includes(query);
   $('#routing-empty',root).hidden=rows.some(row=>!row.hidden);
  }
  function bindReview(form,preview){
   const review=$('#routing-review',form);
   if(!review)return;
   const revision=review.dataset.revision;
   const snapshot=()=>review.isConnected?read(form):null;
   review.onclick=async()=>{
    if(!revision||snapshot()!==preview){invalidate();return;}
    const params={site:'',host:'',remote:'',ha:'',...Object.fromEntries(new FormData(form)),revision};
    await plan('routing',params,undefined,{snapshot});
   };
  }
  async function load(form){
   invalidate();
   const id=serial,preview=form?read(form):'',query=new URLSearchParams(preview);
   query.set('lang',document.documentElement.lang);
   reload.disabled=true;
   root.setAttribute('aria-busy','true');
   message.id='routing-progress';
   message.className='muted';
   message.textContent=uiText("Загрузка…");
   (form||root).append(message);
   const current=()=>id===serial&&root.isConnected&&owner===session&&session.authenticated;
   try{
    const next=await api('/api/routing?'+query);
    if(!current())return;
    if(next.epoch!==data.tailscale.monitor_epoch||!next.html)throw Error(uiText("Условия маршрутизации изменились. Проверьте сеть ещё раз."));
    if(form&&read(form)!==preview){invalidate();return;}
    const filterValue=$('#routing-filter',root)?.value||'';
    const drafts=$$('form',root).map(f=>[f.id,new FormData(f)]);
    root.innerHTML=next.html;
    for(const [name,values] of drafts){
     for(const field of $$('input[type=text]',$('#'+name,root)))field.value=values.get(field.name);
    }
    const search=$('#routing-filter',root);
    if(search)search.value=filterValue;
    decorateFields(root);
    filter();
    if(form){
     const active=$('#'+form.id,root);
     bindReview(active,preview);
     $('#routing-result',active)?.focus();
    }
   }catch(error){
    if(!current())return;
    message.id='routing-error';
    message.className='alert';
    message.textContent=error.message;
    form?.setAttribute('aria-describedby',message.id);
    message.focus();
   }finally{
    if(current()){reload.disabled=false;root.removeAttribute('aria-busy');}
   }
  }
  reload.onclick=()=>load();
  root.onsubmit=e=>{e.preventDefault();void load(e.target);};
  root.oninput=e=>{
   if(e.target.id==='routing-filter'){filter();return;}
   invalidate();
   if(e.target.name!=='ha')$('#routing-ha',root)?.remove();
  };
  root.onclick=e=>{
   const button=e.target.closest('button');
   if(button?.dataset.copyAddress)void copyAddress(button.dataset.copyAddress,button);
   if(button?.hasAttribute('aria-controls'))$('#'+button.getAttribute('aria-controls')+'-title',root).focus();
  };
  void load();
 }
 return {view,bind};
})();
