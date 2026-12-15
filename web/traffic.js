'use strict';

// A ring of interval averages for the current page session only. No new
// timers or requests: use the same counters as the dashboard totals.
const panelTraffic = (() => {
 const span = 60000;
 let previous = null, rates = [];
 const label = (ru,en)=>panelLanguage==='en'?en:ru;
 function reset(){
  previous=null;
  rates=[];
 }
 function sample(dashboard){
  const ts=dashboard?.tailscale, metrics=dashboard?.metrics;
  const rx=metrics?.rx_bytes,tx=metrics?.tx_bytes;
  if(ts?.backend_state!=='Running'||![rx,tx].every(n=>Number.isSafeInteger(n)&&n>=0)){
   reset();
  }else{
   const now=performance.now(), uptime=dashboard?.system?.uptime;
   const node=ts.self?.ID, tun=dashboard.config?.tun;
   const prior=previous;
   const elapsed=prior?now-prior.at:0;
   // Reopen with a baseline after losing a sample window, changing nodes
   // or resetting the interface. Never plot the counter itself as a rate.
   if(!prior||prior.node!==node||prior.tun!==tun||uptime<prior.uptime||
      rx<prior.rx||tx<prior.tx||elapsed>15000||elapsed<0){
    reset();
   }else if(elapsed<1000){
    return; // manual refresh bursts shouldn't skew the next interval
   }else{
    rates=rates.filter(x=>x.end>now-span);
    rates.push({start:prior.at,end:now,rx:(rx-prior.rx)*8000/elapsed,tx:(tx-prior.tx)*8000/elapsed});
   }
   previous={at:now,rx,tx,node,tun,uptime};
  }
  // Focused dashboard controls may suppress a full panel render.
  const chart=document.getElementById('traffic-chart');
  if(chart)chart.innerHTML=content();
 }
 function display(bits){
  if(bits==null)return '—';
  const unit=Math.min(3,Math.floor(Math.log10(Math.max(1,bits))/3));
  const suffix=panelLanguage==='en'?['bit/s','kbit/s','Mbit/s','Gbit/s']:['бит/с','кбит/с','Мбит/с','Гбит/с'];
  return (bits/1000**unit).toLocaleString(panelLocale,{maximumSignificantDigits:3})+' '+suffix[unit];
 }
 function scale(){
  const peak=Math.max(1,...rates.flatMap(r=>[r.rx,r.tx]));
  const magnitude=10**Math.floor(Math.log10(peak));
  return [1,2,5,10].find(n=>n*magnitude>=peak)*magnitude;
 }
 function plot(last){
  const top=scale(), origin=last.end-span;
  const x=ms=>Math.max(0,(ms-origin)*600/span).toFixed(1);
  const y=bits=>(100-bits*100/top).toFixed(2);
  const left=x(rates[0].start);
  function stroke(key){
   const path='M'+left+' '+y(rates[0][key])+rates.map(r=>' L'+x(r.end)+' '+y(r[key])).join('');
   return `<path class="traffic-area traffic-${key}" d="${path} L600 100 H${left} Z"/>
     <path class="traffic-line traffic-${key}" d="${path}"/>`;
  }
  const seconds=label(' с',' s');
  return `<div class="traffic-axis"><span>${display(top)}</span><span>${display(top/2)}</span><span>0</span></div>
   <div class="traffic-traces">
    <svg viewBox="0 0 600 100" preserveAspectRatio="none" focusable="false">
     <path class="traffic-grid" d="M0 0 H600 M0 25 H600 M0 50 H600 M0 75 H600 M0 100 H600 M0 0 V100 M150 0 V100 M300 0 V100 M450 0 V100 M600 0 V100"/>
     ${stroke('rx')}${stroke('tx')}
    </svg>
    <div class="traffic-ticks"><span>−60${seconds}</span><span>−30${seconds}</span><span>${label('Сейчас','Now')}</span></div>
   </div>`;
 }
 function content(){
  const latest=rates.at(-1),waiting=previous?label('Собираю данные о скорости…','Measuring traffic…'):label('Нет данных о трафике','Traffic data unavailable');
  return `<figcaption>
   <strong>${label('Скорость за минуту','Speed over the last minute')}</strong>
   <span class="traffic-legend traffic-rx">${label('Приём','Download')} <b>${display(latest?.rx)}</b></span>
   <span class="traffic-legend traffic-tx">${label('Передача','Upload')} <b>${display(latest?.tx)}</b></span>
  </figcaption>
  ${latest?`<div class="traffic-plot" aria-hidden="true">${plot(latest)}</div>`:`<div class="traffic-wait">${waiting}</div>`}`;
 }
 function view(){
  return `<figure id="traffic-chart">${content()}</figure>`;
 }
 return {sample,reset,view};
})();

function sampleTraffic(dashboard){panelTraffic.sample(dashboard)}
function trafficView(){return panelTraffic.view()}
function resetTraffic(){
 panelTraffic.reset();
 document.getElementById('traffic-chart')?.replaceChildren();
}
