package main

import (
	"html/template"
	"strings"
	"sync"
)

// Keep parsing out of the CLI and the router's startup path. All names, form
// values, notices and attributes stay ordinary strings for contextual escaping.
var routingTemplate = sync.OnceValues(func() (*template.Template, error) {
	return template.New("routing").Parse(routingHTML)
})

func renderRoutingView(v routingView) (string, error) {
	page, err := routingTemplate()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if err := page.Execute(&b, v); err != nil {
		return "", err
	}
	return b.String(), nil
}

func (v routingView) Text(ru, en string) string {
	if v.English {
		return en
	}
	return ru
}

func (v routingView) Issue(key string) string {
	switch key {
	case "local-overlap":
		return v.Text("Пересечение с LAN", "LAN overlap")
	case "overlay-overlap":
		return v.Text("Пересечение с ZeroTier", "ZeroTier overlap")
	case "duplicate":
		return v.Text("Несколько источников", "Multiple sources")
	case "nested":
		return v.Text("Вложенная подсеть", "Nested subnet")
	}
	return key
}

func (v routingView) CanReview() bool {
	if v.Block != "" || v.Revision == "" || v.Local == "" {
		return false
	}
	switch v.Mode {
	case "via":
		return v.Site != "" && v.Via != "" && !v.Already && v.Conflict == v.HA
	case "site":
		return v.Remote != "" && !(v.Already && v.Accept && v.NoSNAT)
	}
	return false
}

const routingHTML = `
<section class="surface" aria-labelledby="routing-heading">
 <div class="section-heading">
  <h2 id="routing-heading">{{.Text "Подсети и узлы" "Subnets and nodes"}} <span class="pill">{{len .Groups}}</span></h2>
  <div class="actions">
   <button type="button" class="text-link" aria-controls="routing-via">4via6 ↓</button>
   <button type="button" class="text-link" aria-controls="routing-site">Site-to-Site ↓</button>
  </div>
 </div>
 {{if not .Complete}}<p class="note warn">{{.Text "Карта неполная. Часть маршрутов или пересечений может отсутствовать." "This map is incomplete. Some routes or overlaps may be missing."}}</p>{{end}}
 <div class="routing-toolbar">
  <div>{{if not .Online}}<span class="status-badge warn">{{.Text "Клиент не в сети" "Client offline"}}</span> {{end}}
   {{if .Complete}}<span>{{if .Accept}}{{.Text "Приём маршрутов включён" "Accepting routes"}}{{else}}{{.Text "Приём маршрутов выключен" "Route acceptance is off"}}{{end}}</span>{{end}}
   <a href="#routes">{{.Text "Подсети и DNS" "Subnets and DNS"}}</a>
  </div>
  {{if .Groups}}<input type="search" class="search" id="routing-filter" aria-controls="routing-map" aria-label="{{.Text "Поиск по подсети или узлу" "Search by subnet or node"}}" placeholder="{{.Text "Подсеть или узел" "Subnet or node"}}" autocomplete="off" spellcheck="false">{{end}}
 </div>
 <ul id="routing-map" role="list">
 {{range .Groups}}
  <li data-prefix="{{.Prefix}}">
   <div class="routing-prefix">
    <h3>{{.Prefix}}</h3>
    {{if .ViaSite}}<small>4via6 · {{$.Text "Площадка" "Site"}} {{.ViaSite}} · {{.IPv4}}</small>{{end}}
    {{range .Issues}}<span class="routing-issue">{{$.Issue .}}</span>{{end}}
   </div>
   <ul class="routing-branches" role="list">
   {{range .Sources}}
    <li>
     {{if eq .Kind "peer"}}
      <bdi>{{or .Name .ID}}</bdi>
      <span>{{if .Primary}}{{$.Text "Основной" "Primary"}}{{else}}{{$.Text "Возможный резерв" "Backup candidate"}}{{end}}</span>
      <span><span class="state-dot{{if .Online}} online{{end}}"></span>{{if .Online}}{{$.Text "В сети" "Online"}}{{else}}{{$.Text "Не в сети" "Offline"}}{{end}}</span>
      <small>{{if eq .Installed "yes"}}{{$.Text "Есть в таблице 52" "In table 52"}}{{else if eq .Installed "no"}}{{$.Text "Нет в таблице 52" "Absent from table 52"}}{{else}}{{$.Text "Таблица 52 недоступна" "Table 52 unavailable"}}{{end}}</small>
     {{else if eq .Kind "local"}}
      <bdi>{{or .Name .ID}}</bdi><span>{{$.Text "Локальный интерфейс" "Local interface"}}</span>
      <span><span class="state-dot{{if .Online}} online{{end}}"></span>{{if .Online}}{{$.Text "Подключён" "Link up"}}{{else}}{{$.Text "Нет связи" "Link down"}}{{end}}</span>
     {{else}}
      <div>{{$.Text "Этот роутер" "This router"}}{{if .Name}}<small><bdi>{{.Name}}</bdi></small>{{end}}</div><span>{{$.Text "Объявляет подсеть" "Advertises subnet"}}</span>
      <small class="routing-approval">{{$.Text "Одобрение проверьте на сервере" "Check approval on the server"}}</small>
     {{end}}
    </li>
   {{end}}
   </ul>
  </li>
 {{end}}
 </ul>
 <p id="routing-empty" role="status" {{if .Groups}}hidden{{end}}>{{.Text "Подходящих маршрутов нет." "No matching routes."}}</p>
 <p class="device-help">{{.Text "Таблица 52 показывает наличие маршрута через Tailscale. Роли узлов указаны по данным клиента. Фактический путь и переключение на резерв требуют проверки." "Table 52 shows whether a route exists through Tailscale. Node roles reflect client data. Verify the actual path and failover separately."}}</p>
</section>
<datalist id="routing-lan">{{range .LAN}}<option value="{{.}}"></option>{{end}}</datalist>
<div class="split routing-tools">
 <form id="routing-via" autocomplete="off" aria-labelledby="routing-via-title">
  <h2 id="routing-via-title" tabindex="-1">{{.Text "Одинаковые подсети · 4via6" "Overlapping subnets · 4via6"}}</h2>
  <p>{{.Text "Если на разных площадках одна и та же подсеть IPv4, назначьте каждой свой номер. По нему клиент различает адреса IPv6." "When sites share an IPv4 subnet, assign each site a unique ID to distinguish their IPv6 addresses."}}</p>
  <input type="hidden" name="mode" value="via" hidden>
  <label>{{.Text "Локальная подсеть IPv4" "Local IPv4 subnet"}}<input type="text" name="local" required list="routing-lan" spellcheck="false" maxlength="64" placeholder="192.168.10.0/24" value="{{if eq .Mode "via"}}{{.Local}}{{end}}"></label>
  <label>{{.Text "Номер площадки (0–65535)" "Site ID (0–65535)"}}<input type="text" name="site" required inputmode="numeric" spellcheck="false" maxlength="64" placeholder="1" value="{{.Site}}"></label>
  <label>{{.Text "IPv4 узла (необязательно)" "Host IPv4 (optional)"}}<input type="text" name="host" spellcheck="false" maxlength="64" placeholder="192.168.10.8" value="{{.Host}}"></label>
  {{if and (eq .Mode "via") .Conflict (not .Already)}}
   <label class="check-row" id="routing-ha"><span>{{.Text "Резерв для той же площадки" "Backup for the same site"}}<small>{{.Text "Другой узел уже сообщает этот маршрут. Подтвердите, что оба роутера ведут в одну LAN, и повторите расчёт. Для другой площадки смените номер." "Another node already offers this route. Confirm both routers lead to the same LAN and calculate again. Use a different ID for a different site."}}</small></span><input type="checkbox" name="ha" value="1" {{if .HA}}checked{{end}}></label>
  {{end}}
  <button type="submit">{{.Text "Рассчитать 4via6" "Calculate 4via6"}}</button>
  {{if eq .Mode "via"}}
   <div id="routing-result" tabindex="-1">
    <h3>{{.Text "Маршрут 4via6" "4via6 route"}}</h3>
    <div class="routing-address"><bdi>{{.Via}}</bdi><button type="button" class="text-link" data-copy-address="{{.Via}}">{{.Text "Скопировать префикс" "Copy prefix"}}</button></div>
    {{if .Address}}<div class="routing-address"><bdi>{{.Address}}</bdi><button type="button" class="text-link" data-copy-address="{{.Address}}">{{.Text "Скопировать адрес узла" "Copy host address"}}</button></div>{{end}}
    {{if .Already}}<p>{{.Text "Этот роутер уже объявляет маршрут." "This router already advertises the route."}}</p>{{end}}
    <p>{{.Text "Проверьте поддержку 4via6 на сервере и клиентах, особенно при работе с Headscale. Одобрите маршрут на сервере и проверьте подключение по IPv6 с другого устройства." "Check server and client support for 4via6, especially with Headscale. Approve the route on the server and test IPv6 access from another device."}}</p>
    {{template "review" .}}
   </div>
  {{end}}
 </form>
 <form id="routing-site" autocomplete="off" aria-labelledby="routing-site-title">
  <h2 id="routing-site-title" tabindex="-1">{{.Text "Связь сетей · Site-to-Site" "Connect networks · Site-to-Site"}}</h2>
  <p>{{.Text "Укажите две непересекающиеся подсети IPv4. Панель подготовит настройки только для этого роутера." "Enter two non-overlapping IPv4 subnets. The panel prepares changes for this router only."}}</p>
  <input type="hidden" name="mode" value="site" hidden>
  <label>{{.Text "Локальная подсеть IPv4" "Local IPv4 subnet"}}<input type="text" name="local" required list="routing-lan" spellcheck="false" maxlength="64" placeholder="192.168.10.0/24" value="{{if eq .Mode "site"}}{{.Local}}{{end}}"></label>
  <label>{{.Text "Удалённая подсеть IPv4" "Remote IPv4 subnet"}}<input type="text" name="remote" required spellcheck="false" maxlength="64" placeholder="192.168.20.0/24" value="{{.Remote}}"></label>
  <button type="submit">{{.Text "Подготовить настройки" "Preview Site-to-Site"}}</button>
  {{if eq .Mode "site"}}
   <div id="routing-result" tabindex="-1">
    <h3>{{.Local}} ↔ {{.Remote}}</h3>
    <p>{{if .Already}}{{.Text "Локальная подсеть уже объявлена." "The local subnet is already advertised."}}{{else}}{{.Text "Локальная подсеть пока не объявлена." "The local subnet is not yet advertised."}}{{end}}
    {{if .RemoteInstalled}}{{.Text "Удалённая подсеть есть в таблице 52." "The remote subnet is in table 52."}}{{else if .RemoteSeen}}{{.Text "Клиент видит удалённую подсеть. Маршрут в таблице 52 не подтверждён." "The client sees the remote subnet. A route in table 52 could not be confirmed."}}{{else}}{{.Text "Клиент пока не видит удалённую подсеть." "The client does not yet see the remote subnet."}}{{end}}</p>
    <p class="note warn">{{.Text "После применения роутер будет объявлять локальную подсеть и принимать маршруты всех разрешённых удалённых подсетей. SNAT будет отключён для всех подсетей, включая ранее объявленные. Заранее проверьте обратные маршруты." "The router will advertise the local subnet and accept routes to all approved remote subnets. SNAT will be off for every subnet, including existing advertisements. Check return routes before applying."}}</p>
    {{if not .Forwarding}}<p>{{.Text "На этом роутере не подтверждена пересылка IPv4." "IPv4 forwarding is not confirmed on this router."}}</p>{{end}}
    <h3>{{.Text "На второй площадке и сервере" "On the other site and the server"}}</h3>
    <ol>
     <li>{{.Text "На втором роутере объявите" "On the other router, advertise"}} {{.Remote}}{{.Text ", включите приём маршрутов и пересылку IPv4, отключите SNAT для подсетей." ", enable route acceptance and IPv4 forwarding, and disable subnet SNAT."}}</li>
     <li>{{.Text "Одобрите обе подсети на сервере Tailscale или Headscale. Разрешите нужный обмен между ними в политике сети." "Approve both subnets on the Tailscale or Headscale server. Allow the required traffic between them in the network policy."}}</li>
     <li>{{.Text "На обеих площадках проверьте обратный маршрут через свой роутер, правила LAN и связь с нужными устройствами." "On both sites, check the return route through each site's router, LAN rules and connectivity to the intended devices."}} <a href="#lan-access">{{.Text "Доступ устройств" "Device access"}}</a></li>
    </ol>
    {{template "review" .}}
   </div>
  {{end}}
 </form>
</div>
{{define "review"}}
 {{if .Block}}<p class="note warn">{{.Block}}</p>
 {{else if .CanReview}}
  <button id="routing-review" class="primary" type="button" data-revision="{{.Revision}}">{{.Text "Проверить изменения" "Review changes"}}</button>
 {{else if and (eq .Mode "site") .Already .Accept .NoSNAT}}<p>{{.Text "Настройки этого роутера уже подходят." "This router already has these settings."}}</p>{{end}}
{{end}}`
