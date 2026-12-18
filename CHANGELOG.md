# Изменения

## 1.25.0

**Русский**

- В «Публикации маршрутов» можно предоставить доверенным устройствам доступ к действующим спискам сайтов. По умолчанию доступ закрыт. Публикация адресов, локальные подсети и Exit Node сохраняют свои настройки.
- На принимающем роутере выбирайте разные списки у нескольких источников. Источники проверяются по идентификатору и основным маршрутам Tailscale. Старые правила сохраняют прежние границы.
- [ZHeadscale 0.22.0](https://github.com/Zhanchuraev/ZHeadscale/releases/tag/v0.22.0) умеет получать списки и запрашивать DNS для выбранных имён и поддоменов. Новые адреса требуют действующего маршрута, иногда и одобрения на сервере. Для отдельных клиентов LAN доступна условная пересылка DNS. [Инструкция](README.ru.md#выбор-списков-и-dns-на-другом-устройстве).

**English**

- Share enabled IPv4 lists with selected tailnet devices. Access is off by default. Existing LAN, public routes and exit settings are preserved.
- Select lists per source for LAN clients. Named grants are matched against primary routes. ZHeadscale 0.22.0 supports split DNS for selected domains and subdomains. Conditional DNS forwarding is optional for LAN clients.

## 1.24.0

**Русский**

- В «Маршрутах DNS» теперь один редактор для доменов, IP-адресов и подсетей. Каталог хранит до 2048 записей. Списки можно загружать и скачивать в TXT.
- В «Правилах маршрутизации» выберите список и политику Keenetic. Правило можно отключить или удалить отдельно. При создании списка маршруты не включаются.
- Проверка выявляет пересечения политик и показывает имена без ответа DNS. Внешние IPv4 публикуются без Exit Node. IPv6 сохраняется в списке для редактирования и экспорта. Указывайте поддомены отдельно.
- Обновление сохраняет прежние объявления и настройки приёма. Пользовательские списки в дистрибутив не входят.

**English**

- DNS routes now has one editor for domains, IP addresses and subnets, with TXT import and export and up to 2048 saved entries.
- Choose a list and a Keenetic policy under Routing rules. Disable or delete a rule independently. Saving a new list does not publish it.
- Review detects overlapping policies and reports unresolved names. Publish IPv4 without an exit node. IPv6 is stored for editing and export. Enter subdomains separately.
- Existing advertisements and reception settings are preserved. Private lists are excluded from the release.

## 1.23.0

**Русский**

- Публикация маршрутов получила три вкладки. Для IPv4 можно выбрать узел или сеть, указать маску и описание. Для DNS можно создать несколько списков доменов и включать их отдельно.
- Добавлены импорт и выгрузка TXT. В каталоге помещается 1024 записи. Можно включить до 64 разных записей вместо 32. После разрешения DNS общий предел остаётся 64 сети с учётом локальных. Перед записью панель проверяет весь набор.
- В приёме маршрутов можно сразу отметить несколько клиентов и источников. Доступны все устройства из текущего списка и выбор с исключениями. Изменения применяются после подтверждения.
- Обновление сохраняет прежние объявления. Штатные статические маршруты, локальные подсети и Exit Node менять не требуется. [Инструкция](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.23.0/README.ru.md#публичные-маршруты-без-exit-node).

**English**

- Route publishing now has tabs for IPv4 hosts and networks, named DNS lists and receiving routes. Each entry or list has its own switch.
- Import or download plain text. Store 1024 entries and enable up to 64 distinct inputs. The combined ceiling of 64 advertised prefixes including LANs still applies after DNS resolution. Review the full plan before applying.
- Select multiple sources for one or more existing clients, including all listed devices or all except selected. Native static routes and existing advertisements remain unchanged on upgrade. [Setup](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.23.0/README.md#public-routes-without-an-exit-node).

## 1.22.0

**Русский**

- В разделе «Сетевые правила → Публикация маршрутов» можно вручную добавить домены, IPv4 и подсети /24–/32. Перед публикацией панель показывает изменения и проверяет пересечения.
- Политику доступа Keenetic или подключение выбирают на источнике. Выход общий для опубликованных адресов и клиентов Exit Node, если он включён. Включать Exit Node для публикации не требуется.
- Для каждого клиента LAN можно принять внешние маршруты сразу от нескольких устройств. Переключатель не меняет публикацию локальных подсетей. На iPhone используйте [ZHeadscale 0.19.0](https://github.com/Zhanchuraev/ZHeadscale/releases/tag/v0.19.0).
- Убрана интеграция с XKeen. Если она была активна, сначала отключите раздачу сервисов, импорт и старый приём в предыдущей панели. Выберите обычный выход или политику Keenetic. [Инструкция и ограничения DNS](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.22.0/README.ru.md#публичные-маршруты-без-exit-node).

**English**

- Under Network rules → Route publishing, enter hostnames, IPv4 addresses and /24–/32 networks. Review the prefix changes and conflicts before applying.
- Choose one uplink or Keenetic policy on the publisher. Existing exit clients share that choice. No exit node is required.
- Each LAN client can accept public routes from several devices without changing local advertisements. iPhone support is available in ZHeadscale 0.19.0.
- Removed the XKeen integration. Disable active service sharing, import and old source selections in the previous version before upgrading. Choose system routing or a Keenetic policy. [Setup and DNS limitations](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.22.0/README.md#public-routes-without-an-exit-node).

## 1.21.0

**Русский**

- В разделе XKeen появились «Сервисы по доменам». Выберите получателя и сервисы YouTube, Instagram и ChatGPT. Источник передаёт соединения локальному SOCKS5 по имени сайта. Правила Xray остаются на роутере.
- Приём доступен в ZHeadscale 0.18 и на второй панели для одного клиента LAN. Добавлены проверка устройства, отдельное подтверждение и счётчики DNS и TCP.
- Функция по умолчанию выключена. Нужна свободная служебная сеть 10.253.240.0/20. Поддерживаются системный DNS и TCP 80/443. Ограничения и отключение описаны в README.

**English**

- XKeen now supports domain selection for YouTube, Instagram and ChatGPT. Choose one receiving peer. The source passes connections by hostname to its local SOCKS5 listener.
- Receive in ZHeadscale 0.18 or on another router for one LAN client. Includes peer validation, explicit confirmation and DNS/TCP counters.
- Off by default. Requires an unused 10.253.240.0/20 service subnet. Supports system DNS and TCP 80/443. See the README for limitations and rollback.

## 1.20.0

**Русский**

- В разделе **XKeen** два направления. Откройте **Раздавать через этот роутер**, чтобы выбрать сервисы, адреса или подходящие правила XKeen. Один переключатель останавливает всю раздачу панели после подтверждения. Вкладка **Использовать на этом роутере** показывает доступ локальных устройств и открывает выбор источника.
- Для выборочной маршрутизации включать Exit Node не требуется. После фоновой проверки панель показывает имена без подходящего IPv4. Остальные маршруты продолжают работать.
- В **Дополнительных настройках** можно объединить соседние IPv4 без добавления лишних адресов. С этой опцией полный импорт принимает до 64 уникальных записей вместо 32. Лимит панели после DNS и объединения составляет 64 сети вместе с обычными подсетями. Новым префиксам может потребоваться одобрение на сервере.
- Обновление сохраняет клиент Tailscale, выход и правила доступа. Объединение выключено по умолчанию.

**English**

- **XKeen** now has two directions. **Share through this router** lets you choose services, destinations or eligible XKeen rules. One switch stops all panel-managed public sharing after confirmation. **Use on this router** shows LAN grants and opens the source selector.
- Selective routing works without enabling an exit node. After a background DNS check the panel lists names without usable IPv4 answers. Other routes keep working.
- Under **Advanced settings**, merge adjacent IPv4 prefixes without including additional addresses. This lets full imports accept up to 64 unique entries instead of 32. The overall panel limit after DNS and merging is 64 prefixes including ordinary subnets. New prefixes may need controller approval.
- Upgrading preserves the Tailscale client, outbound connection and access policies. Merging is off by default.

## 1.19.3

**Русский**

- На главной странице появится предупреждение, если старый обработчик 95 при обновлении сетевых правил перезапускает S07 и ждёт Exit Node. Это ожидание может задерживать запуск следующих обработчиков, включая XKeen.
- В разделе **Диагностика → Обновление правил сети** можно повторить проверку. Для проверенных вариантов доступно исправление с резервной копией и возврат к исходному файлу. После ручных правок панель блокирует автоматическую замену.
- Установка версии 1.19.3 только добавляет проверку. Для замены обработчика нужно отдельно подтвердить действие. Панель не перезапускает VPN и не меняет конфигурацию XKeen.

**English**

- The dashboard warns when an old netfilter callback restarts S07 and waits for an exit node. That wait can delay other callbacks, including XKeen.
- **Diagnostics → Network rule updates** offers a fresh check and, for recognized versions, a backed-up repair and restore. The panel refuses to overwrite edits made after the backup.
- Installing this update enables detection only. Replacing the callback requires separate confirmation. The panel leaves the VPN running and preserves XKeen settings.

## 1.19.2

**Русский**

- В меню «Сетевые правила» появился пункт **XKeen**. Здесь можно выбрать сервисы, добавить адреса вручную, настроить исключения, лимит и выход. В «Подсети и DNS» остались сводка и ссылка на редактор.
- Нажмите на IP в списке устройств, чтобы открыть выбор источника маршрутов именно для этого клиента. На телефоне кнопка «Приём маршрутов» ведёт прямо к списку.
- Поиск по настройкам дожидается загрузки сервисов и раскрывает блок импорта. Обновление сохраняет текущие правила и режим Exit Node.

**English**

- **XKeen** now appears under Network rules. Choose services, enter destinations, set exclusions and limits, and select egress. Subnets and DNS keeps a summary and a link to the editor.
- Select a local IP to edit that device’s route source. On mobile, use Receive routes to jump to the receiving section.
- Settings search waits for the service catalog and expands the import controls. Existing rules and exit node settings are preserved.

## 1.19.1

**Русский**

- При перестройке сетевых правил Keenetic панель до четырёх раз перепроверяет доступность XKeen перед снятием маршрутов. Если DNS временно не отвечает, панель повторяет запрос перед сокращением списка.
- Если во время проверки вы изменили выбор сервисов или исключения, приоритет остаётся за вашими настройками.

**English**

- Background refresh rechecks XKeen up to four times during a Keenetic netfilter reload and retries partial DNS results before withdrawing routes.
- Manual settings saved while a background check is in progress take precedence.

## 1.19.0

**Русский**

- В разделе «Подсети и DNS» можно найти сервисы XKeen по названию, проверить адреса из правил и локальных категорий GeoSite и выбрать нужные группы. Добавлены шаблоны популярных сервисов.
- Выборочная раздача учитывает исключения и лимит внешних маршрутов. Панель обновляет IP по DNS и перепроверяет адреса управления и прокси. Новые имена в группах требуют подтверждения.
- Обновление сохраняет текущие объявления, настройки XKeen, выход и клиент Tailscale. [Настройка и ограничения](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.19.0/README.ru.md#выбор-сервисов-xkeen).

**English**

- Find and choose XKeen services by name. Review exact destinations from explicit rules, local GeoSite categories and built-in templates.
- Selective sharing supports exclusions, a route budget, DNS refresh and management and proxy address checks. Approve newly discovered names before sharing.
- Upgrading preserves existing advertisements, egress, XKeen settings and the Tailscale client. [Setup and limitations](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.19.0/README.md#choosing-xkeen-services).

## 1.18.0

**Русский**

- В разделе «Подсети и DNS» можно раздать точные адреса из правил XKeen и включить автоматическое обновление списка. Перед сохранением видны подходящие записи и количество пропущенных целей. Отдельные записи можно скопировать в ручной список.
- Для каждого клиента LAN можно выбрать один источник внешних маршрутов или оставить автоматический приём только частных сетей. Учитываются одобренные внешние IPv4 основного узла от /24 до /32, включая объявленные вручную.
- Функция выключена по умолчанию. Обновление сохраняет выход, LAN, настройки XKeen и клиент Tailscale. Для работы не требуется Exit Node. [Настройка и ограничения](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.18.0/README.ru.md#раздача-маршрутов-xkeen-и-выбор-источника).

**English**

- Preview eligible XKeen destinations and skipped targets, copy selected entries to the manual list or enable automatic sync.
- Choose one source of dynamic public IPv4 routes per LAN client or accept only private automatic routes. This includes the primary peer’s approved /24 to /32 public routes regardless of whether they came from XKeen or a manual advertisement.
- Sharing is opt-in. The update preserves egress, LAN, XKeen and Tailscale client settings. No exit node is required. [Setup and limitations](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.18.0/README.md#advertising-xkeen-routes-and-choosing-a-source).

## 1.17.0

**Русский**

- В «Подсети и DNS» появились независимые настройки «Принимать маршруты» и «Раздавать маршруты». В обычном Headscale и Tailscale можно направить отдельные внешние IPv4 через другой роутер без Exit Node. Обновление сохраняет текущие настройки. Одобрение маршрутов и права доступа остаются на сервере.
- До 32 записей в группе — точные домены, IPv4 или сети от /24 до /32. Всего до 64 префиксов с учётом ручных подсетей. Панель проверяет пересечения и примерно раз в минуту обновляет A-записи через системный DNS. При ошибке убирает адреса, зависящие только от недоступного имени. Общие IP могут затронуть несколько сайтов. Отключение группы сохраняет ручные маршруты и LAN.
- Публичные маршруты и клиенты Exit Node используют один общий выход. В режиме «XKeen — по правилам роутера» проверяются цепочки Hybrid, порты и основной WAN. Разрешённые исключения выходят напрямую. Перед остановкой или обновлением XKeen выберите другой безопасный выход. [Настройка и ограничения](README.ru.md#публичные-маршруты-без-exit-node).
- В разделе «Выход в интернет → Маршруты сайтов» можно направить отдельные сайты через выбранный Exit Node. До 32 доменов с поддоменами для клиентов с политикой по умолчанию и DNS роутера. Нужны ОС 5.1 и новее, поддержка маршрутов DNS и OpkgTun в приоритетах подключений.
- Правило можно приостановить, возобновить или удалить. Панель проверяет пересечения, показывает изменения перед подтверждением и сверяет запись. При несохранённых настройках роутера запись блокируется.
- Вкладка App Connector позволяет включить роль в облачной сети Tailscale и посмотреть домены и количество обнаруженных адресов. Домены и доступ задаются на сервере.

**English**

- **Subnets and DNS** now has independent **Accept routes** and **Advertise routes** controls. Standard Headscale and Tailscale networks can route individual public IPv4 destinations through another router without an exit node. Upgrading preserves existing settings. Route approval and permissions stay on the controller.
- Enter up to 32 exact hostnames, IPv4 addresses or /24 to /32 networks. The 64-prefix limit includes manual subnets. The panel checks for overlaps and refreshes A records through system DNS about once a minute. A failed lookup withdraws addresses exclusive to that name. Shared IPs may affect multiple sites. Disabling the group keeps manual routes and LAN prefixes.
- Public routes and exit node clients share one outbound connection. **XKeen — follow router rules** checks Hybrid chains, listeners and the main WAN. Explicit exceptions go directly. Select a different safe connection before stopping or upgrading XKeen. [Setup and limitations](README.md#public-routes-without-an-exit-node).
- In Internet access → Site routes, send selected sites through the active exit node. Up to 32 domains and their subdomains apply to clients using the default policy and router DNS. Requires OS 5.1 or later, DNS routes and OpkgTun in connection priorities.
- Pause, resume or delete individual rules. The panel checks domain overlaps, previews changes and verifies writes. Unsaved router settings block writes.
- The App Connector tab lets you enable the role on a Tailscale cloud network and inspect domains and learned address counts. Configure domains and permissions on the controller.

## 1.16.0

**Русский**

- В разделе «Выход в интернет» откройте «Выход для устройств». Найдите зарегистрированного клиента по имени, IP или MAC и назначьте ему существующую политику Keenetic с единственным подключением Tailscale. Для возврата выберите политику сегмента или доступную обычную политику.
- Перед назначением панель проверяет выбранный Exit Node, доступ к своей LAN и маршрут IPv4 в таблице политики. Перед сохранением она сверяет, что меняется только выбранное устройство. Несохранённые изменения в Keenetic блокируют запись.
- Все назначенные устройства используют один активный выход роутера. При отключении выхода политика остаётся на устройстве. После обновления распределение клиентов и настройки Tailscale сохраняются.

**English**

- Open Exit node for LAN devices under Internet access to find a registered client by name, IP or MAC. Assign an existing Keenetic policy dedicated to Tailscale, restore segment inheritance or return to an available regular policy.
- Before assigning an exit, the panel checks the selected Exit Node, LAN access and the policy's IPv4 route. Only the selected client's binding may change. Unsaved Keenetic changes block writes.
- Assigned clients share the router's active exit. Their policy stays in place if the exit is turned off. Updating the panel preserves existing assignments and Tailscale settings.

## 1.15.0

**Русский**

- В разделе «Выход в интернет» можно назначить резервный Exit Node для текущего профиля. После трёх последовательных сбоев панель проверит доступность резерва и попробует переключиться один раз. Возврат на основной узел выполняется вручную. По умолчанию резервирование выключено.
- Кнопка «Проверить интернет» проверяет IPv4 через выбранный выход. После выбора узла в панели проверка запускается автоматически. Отдельно показаны проблемы с DNS, маршрутом и контрольными точками.
- При переходе между двумя внешними узлами сохраняется выбор «Доступ к своей LAN». Переключение не использует промежуточный прямой выход.

**English**

- In Internet access, assign a standby exit node to the active profile. After three consecutive failures the panel verifies the backup and attempts a single switch. Select the primary again to return. Failover is off by default.
- Check internet access tests IPv4 through the selected exit. The panel runs the same check after a selection and distinguishes DNS, route and connectivity problems.
- Switching between external exit nodes preserves the LAN access setting without selecting direct internet access in between.

## 1.14.5

**Русский**

- Форма входа теперь выглядит как в веб-конфигураторе Keenetic. Под заголовком «Вход в веб-конфигуратор» сразу идут поля с подсказками «Имя пользователя» и «Пароль» внутри. При первом запуске сохранена инструкция по созданию учётной записи панели.

**English**

- The sign-in form now matches the Keenetic web configurator. Username and password hints appear inside the fields directly below the heading. First-time setup still explains how to create a panel account.

## 1.14.4

**Русский**

- В «Клиентах» появились вкладки Tailscale и «Клиенты роутера». В локальном списке можно найти устройство по имени, IP или MAC, скрыть отключённых клиентов и открыть карточку. «Разбудить по сети» запрашивает подтверждение для выбранной сетевой карты и сегмента.
- В меню шестерёнки доступны язык, оформление, журнал, консоли Keenetic, поддержка и выход. «Перезагрузка» относится ко всему роутеру и требует отдельного подтверждения.
- Обновление данных теперь рядом с заголовком «Системный монитор». Время обновления и ссылка на GitHub перенесены в «Клиент и панель». Индикатор прокрутки меню стал серым.

**English**

- Devices now has Tailscale and Router clients tabs. Search local devices by name, IP or MAC, hide offline clients and open a client card. Wake on LAN asks you to confirm the adapter and segment.
- The gear menu has language, appearance, router logs, console links, support and sign-out controls. Reboot requires a separate confirmation and restarts the entire router.
- Refresh moved to System monitor. Client and panel shows the last refresh time and the GitHub link. The navigation scrollbar is now grey.

## 1.14.3

**Русский**

- Под выбором языка появились «Не могу войти» и «Центр поддержки». Нажмите на команду сброса, чтобы скопировать её для SSH. В центре поддержки есть инструкция, ссылки на GitHub, выпуски и почту автора.
- Лупа рядом с шестерёнкой и сочетание Ctrl+K или ⌘K открывают поиск по 40 настройкам и разделам. Выбранный пункт подсвечивается, запрос остаётся в браузере.
- Из бокового меню убрана строка со статусом и версией. При потере связи предупреждение остаётся видимым.

**English**

- Added **Can't sign in** and **Support center** below the language selector. Copy the reset command for SSH or open the guide, repository, release history, issue tracker and contact email.
- Use the magnifying glass next to the gear, Ctrl+K or ⌘K to search 40 settings and sections. Selected targets are highlighted. Queries stay in the browser.
- Removed the duplicate connection status and version from the sidebar. Connection warnings remain visible.

## 1.14.2

**Русский**

- Исправлено чтение адресов на роутерах с PPP и PPPoE. Когда маска указана у удалённого конца соединения, панель теперь корректно строит список сегментов LAN и клиентов Wake-on-LAN. Адреса обоих концов учитываются при проверке пересечений. Настройки провайдера не меняются.

**English**

- Fixed LAN segment and Wake-on-LAN discovery on routers with PPP and PPPoE interfaces that report the prefix length on the peer. Both endpoints take part in overlap checks. ISP settings are unchanged.

## 1.14.1

**Русский**

- Wake-on-LAN стал доступен для зарегистрированных спящих компьютеров без текущего IPv4. Если Keenetic забыл сегмент, выберите его вручную. Пакет уйдёт только в выбранный сегмент. Появление адреса после пробуждения не мешает проверке устройства.
- Команда `tailscalekeen wake-status` выводит сводку без адресов и имён. [Инструкция](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.14.1/README.ru.md#пробуждение-компьютера).

**English**

- Wake-on-LAN now supports registered offline computers without an IPv4 lease. If the router has forgotten the segment, choose one explicitly. Only that segment receives a packet. The status check can recognize a device after it acquires an address.
- `tailscalekeen wake-status` prints counts without names or addresses. [Guide](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.14.1/README.md#wake-a-computer).

## 1.14.0

**Русский**

- В разделе **Доступ устройств** для каждого клиента можно ограничить доступ к удалённым IPv4-подсетям по протоколу, портам и расписанию. Ограничения распространяются и на автоматически добавляемые маршруты. При обновлении существующие разрешения сохраняются.
- В разделе **Клиенты** можно разбудить компьютер по Wake-on-LAN, проверить его адреса и сегмент перед отправкой, затем отдельно проверить, появился ли он в сети.
- Для расписаний нужен модуль `xt_time` и верное время. Смещение UTC задаётся вручную. Перед откатом на старую версию заблокируйте устройства с ограничениями. [Инструкция](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.14.0/README.ru.md#ограничения-для-одного-устройства).

**English**

- **Device access** supports per-device protocols, destination ports and weekly schedules for remote IPv4 subnets, including future automatic routes. Existing permissions are preserved on upgrade.
- **Devices** includes Wake-on-LAN with a target and segment review and a separate online status check.
- Schedules require `xt_time`, an accurate clock and a fixed UTC offset. Block restricted devices before downgrading to a version that ignores limits. [Guide](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.14.0/README.md#per-device-limits).

## 1.13.0

**Русский**

- В разделе **Сетевые правила → Карта маршрутов** показаны подсети, основные узлы, возможный резерв и пересечения.
- Мастер 4via6 рассчитывает адрес устройства и префикс площадки. Объявление маршрута требует подтверждения. Для Site-to-Site проверяйте обе площадки. Приём маршрутов и отключение SNAT действуют на весь клиент.
- Управление службой панели и штатной интеграцией S07 перенесено в Go. Обновление самой панели не включает новые маршруты. [Инструкция](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.13.0/README.ru.md#карта-маршрутов).

**English**

- The **Route map** shows subnets, primary nodes, potential backups and overlaps.
- Calculate a 4via6 prefix and device address, review the advertisement or configure the local side of a site-to-site link. Route acceptance and subnet SNAT affect the whole client.
- Go now controls the panel service and managed S07 integration. Updating the panel does not enable new routes. [Guide](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.13.0/README.md#route-map).

## 1.12.0

**Русский**

- В разделе **Интернет → Профили подключения** можно добавлять сети Tailscale и Headscale, выбирать сохранённый профиль и возвращаться к предыдущему. Перед переключением откройте панель по LAN. Активные правила LAN и особая политика выхода блокируют смену сети.
- Кнопка **Запомнить настройки** сохраняет параметры без ключей для сравнения. Панель показывает срок действия ключа устройства и различает повторный вход, ожидание одобрения и подключение.
- При неполном ответе GitHub панель повторяет проверку по точному тегу релиза. Сохраняются проверки адресов и SHA-256. С версии 1.11.1 обновляйтесь в панели. Если версия 1.11.0 или старше сообщает `Incomplete release assets` из-за регистра букв, нужен [разовый переход через SSH](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.12.0/README.ru.md#переход-на-tailscalekeen-1111).

**English**

- Use **Internet → Connection profiles** to add Tailscale or Headscale networks, switch saved profiles and return to the previous one. Connect over LAN before switching. Active LAN rules and custom egress policies prevent a network change.
- Save settings for comparison without keys. Check device key expiry and distinguish sign-in, approval and connected states.
- When GitHub returns incomplete metadata, the panel checks the exact release tag again. URL and SHA-256 verification remain in place. Update from 1.11.1 in the panel. If 1.11.0 or earlier reports `Incomplete release assets` because of the repository case change, [update once over SSH](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.12.0/README.md#upgrading-to-tailscalekeen-1111).

## 1.11.1

**Русский**

- Панель и проект на GitHub теперь называются **TailscaleKeen**. Обновлятор поддерживает оба написания. Если в версии 1.11.0 или более ранней проверка выдаёт ошибку `Incomplete release assets`, [один раз обновите панель через SSH](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.11.1/README.ru.md#переход-на-tailscalekeen-1111).
- Диагностика распознаёт вариант запуска XKeen WebUI от umarcheh001. Общие подсети Tailscale и ZeroTier остаются в списке пересечений. Панель считает их по префиксам и показывает отдельно от предупреждений о пересечениях с LAN.
- Проверка Headscale различает недоступность сетевого пути и ошибку HTTPS. Когда другой протокол отвечает, отсутствие пути по одному семейству адресов видно в деталях проверки.

**English**

- The panel and GitHub project are now **TailscaleKeen**. The updater accepts both repository spellings. If 1.11.0 or earlier reports `Incomplete release assets`, [upgrade once via SSH](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.11.1/README.md#upgrading-to-tailscalekeen-1111).
- Recognize the umarcheh001 XKeen WebUI init script. Count Tailscale prefixes overlapping ZeroTier once and keep them in the Routes view, separate from LAN warnings.
- Distinguish an unavailable route or source address from an HTTPS failure. When the other address family works, the affected one remains visible in check details.

## 1.11.0

**Русский**

- Появился раздел **Статус → Состояние сети** с картой активных соединений, счётчиками Direct, DERP и Peer Relay и предупреждением об истечении ключа роутера. У неактивных клиентов последнее имя DERP больше не выдаётся за текущий путь.
- Добавлен поиск источников подсетей, пересечений LAN и ZeroTier, дубликатов и вложенных сетей. Проверяется наличие префикса в таблице 52. Отдельно показаны признаки установки XKeen, XKeen WebUI, HydraRoute Neo и NeoFit.
- По запросу доступны проверки Headscale по IPv4 и IPv6, DNS, MagicDNS, признаков AdGuard, регионов DERP, MTU интерфейса и серий ICMP. Добавлен сводный отчёт без сетевых идентификаторов. Поддержаны обе темы и языки панели.

**English**

- Added **Status → Network health** with active connection paths, Direct, DERP and Peer Relay counters and router key expiry warnings. Idle peers no longer show an old DERP region as an active transport.
- Added searchable route sources, LAN and ZeroTier overlaps, duplicate and nested networks, exact prefix checks in table 52 and installation indicators for XKeen, XKeen WebUI, HydraRoute Neo and NeoFit.
- Added on-demand IPv4 and IPv6 Headscale checks, DNS, MagicDNS, AdGuard indicators, DERP timings, interface MTU, ICMP history and a summary export without network identifiers. Both languages and themes are supported.

## 1.10.2

**Русский**

- При обновлении установщик и стартовый обработчик LAN больше не ждут друг друга. Панель начинает отвечать по HTTP, а затем проверяет правила LAN в фоне после освобождения блокировки. Отключённые и сторонние обработчики не запускаются.

**English**

- Break the installer/startup lock cycle. The server starts accepting HTTP requests before the background LAN sync waits for the installer to finish. Disabled and third-party hooks are left alone.

## 1.10.1

**Русский**

- Обработчики LAN и выхода Tailscale до двух секунд ждут освобождения панели. При ошибке в журнале панели фиксируются имя обработчика и этап сбоя без вывода сетевых команд.
- При перезагрузке XKeen панель проверяет готовность цепочек перед повторной установкой правил. Защита от непредусмотренного выхода в интернет остаётся включённой. Для выхода через XKeen больше не требуется опрашивать список политик Keenetic из обработчика.

**English**

- LAN and egress hooks wait up to two seconds for the operation lock. The audit log identifies a failed hook and stage without storing command output.
- During XKeen reloads, verify proxy targets before retrying an interrupted install, keeping the exit guard in place. XKeen synchronization no longer queries the router's native policy list.

## 1.10.0

**Русский**

- В «Сетевых правилах» появился раздел «Порты и сервисы». Настройте HTTP, HTTPS, TCP или TLS → TCP на локальное приложение, скопируйте адрес и измените назначение. Удаление учитывает конкретный путь. Для именованных сервисов есть приостановка и возобновление объявления.
- Панель читает правила Serve с роутера, проверяет конфликты и сверяет конфигурацию до и после применения. Funnel, временные и неподдерживаемые правила защищены от редактирования. Команда `tailscalekeen serve-status` показывает состояние в JSON.
- Добавлены проверка DNS и MagicDNS, запросы A и AAAA, проверка связи с узлом по ICMP и PeerAPI, рекомендация выходного узла с подтверждением. Монитор показывает график скорости за последнюю минуту. Обновлены меню, таблицы и мобильная вёрстка.
- Установка панели сама не создаёт правил, не обновляет клиент и не меняет nginx. [Инструкция и ограничения](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.10.0/docs/client-coverage.ru.md).

**English**

- **Network rules → Ports and services** supports private HTTP, HTTPS, TCP and TLS-terminated TCP forwarding, address copying, target editing and path-specific removal. Pause and resume named service advertisements.
- Review conflicts and verify the live configuration before and after applying a rule. Funnel, temporary listeners and unsupported handlers stay read-only. Run `tailscalekeen serve-status` for JSON status.
- Check DNS and MagicDNS, A and AAAA records, ICMP and PeerAPI connectivity, and review an exit node suggestion. View one minute of traffic history in the monitor. Navigation, tables and small screens have been refined.
- Panel installation leaves existing listeners, nginx and the Tailscale client intact. [Guide and limitations](https://github.com/Zhanchuraev/TailscaleKeen/blob/v1.10.0/docs/client-coverage.md).

## 1.9.3

**Русский**

- При обновлении панели служба маршрутизации S07 теперь переходит на новый исполняемый файл вместе с панелью. Установщик проверяет запуск и состояние маршрутов. При ошибке он восстанавливает прежнюю версию. Изменение касается только работающей службы, которую ранее перенесла на Go сама панель.
- Обновление клиента Tailscale проверяет сохранность маршрутов к устройствам, принятым подсетям и выбранному Exit Node. Если после повторной проверки ранее работавшие маршруты или правила Tailscale отсутствуют, запускается откат клиента.
- В диагностике появились предупреждения о запуске из старого файла и о пропавших цепочках или переходах iptables. Проверка учитывает режим netfilter и не меняет правила роутера.

**English**

- Panel updates now restart the active S07 routing service from the new executable, verify its routing state and restore the previous version on failure. Only services previously migrated to Go by TailscaleKeen are eligible.
- Tailscale client updates verify routes to devices, accepted subnets and the selected exit node. If previously working routes or firewall rules are still missing after a recheck, the updater starts a rollback.
- Diagnostics now warn about stale executables and missing iptables chains or jumps. Firewall checks respect the netfilter mode and leave router rules unchanged.

## 1.9.2

**Русский**

- Исправлена ошибка «Проверка сессии не пройдена» при входе и создании первой учётной записи в 1.9.1. Панель сохраняет новый код формы, а после выхода очищает предыдущий сеанс. Серверная проверка остаётся включённой.
- Если войти в 1.9.1 не получается, [обновите только панель через SSH](README.ru.md#обновления), затем перезагрузите страницу. Сбрасывать пароль не нужно. Обновление сохраняет учётную запись, клиент Tailscale и сетевые настройки.
- Перед публикацией GitHub Actions проверяет в Chrome вход, первичную настройку, выход и повторный вход с новой сессией.

**English**

- Fixed the session validation error on sign-in and first account setup introduced in 1.9.1. The panel retains the new form token and clears the previous session on sign-out. Server-side validation remains enabled.
- If you cannot sign in to 1.9.1, [update the panel only via SSH](README.md#upgrade-an-existing-panel) and reload the page. No password reset is needed. The update preserves your account, Tailscale client and network settings.
- Before publishing, GitHub Actions checks sign-in, first account setup, sign-out and signing back in with a new session in Chrome.

## 1.9.1

**Русский**

- В «Подсетях и DNS», параметрах Exit Node и дополнительных настройках клиента можно отменить правки в отдельной форме. Если изменить данные во время проверки, панель отменит устаревшее подтверждение.
- Панель различает пропажу связи с роутером и отключение клиента от сети. Повторная проверка связи сохраняет ввод. Увеличен контраст текста в обеих темах, на невысоких экранах меню занимает меньше места.
- Исправлены запаздывающие ответы журналов и повторное создание копии при двойном нажатии. Taildrop сохраняет файл и получателя при возврате к активной передаче. Отмена подтверждения AWG возвращает введённый профиль в скрытое поле.
- В «Доступе устройств» адрес без маски и маска с точками обрабатываются одинаково в списке и в разрешениях. При отключении правил панель снимает собственный обработчик netfilter.
- Уточнены проверки остановки клиента перед откатом, обработка неполного восстановления и сброса времени на роутере. При выходе панель очищает открытые формы и сведения об устройствах. Обновление самой панели сохраняет выбранный клиент.

**English**

- Discard edits independently in subnet, DNS, exit node and advanced client forms. Changing values while a preview is loading cancels the outdated preview.
- The panel distinguishes an unreachable router from an offline client. Retry keeps edits intact. Both themes have clearer labels and short desktop screens have a more compact menu.
- Fixed out-of-order logs and duplicate backup creation on double-click. Returning to an active Taildrop transfer keeps the file and recipient. Cancelling an AWG preview restores the masked draft.
- Device access now handles individual IPs and dotted masks consistently. Disabling the policy removes the panel’s own netfilter hook.
- Improved rollback checks when the client cannot stop, a restore is incomplete or the router clock resets. Signing out clears open forms and device details. Updating the panel keeps the installed client.

## 1.9.0

**Русский**

- Новые установки используют официальный Tailscale Stable. Обновление панели сохраняет выбранную сборку.
- В разделе **Интернет → AmneziaWG** можно отдельно установить проверенную по SHA-256 сборку LiuTangLei для ARM64, обновить её и вернуться на официальный клиент. Сборка v1.106.4-r4 использует базу 1.106.4. Понижение требует отдельного согласия и подтверждённого выключенного Tailnet Lock.
- Добавлены создание, импорт и экспорт JSON, пробное включение AmneziaWG 3.1 и автоматическая попытка возврата через 120 секунд без подтверждения. Режим применяется ко всему узлу, для связи нужен совместимый профиль с обеих сторон. [Инструкция](README.ru.md)

**English**

- Fresh installations use official Tailscale Stable. Panel upgrades keep the chosen client.
- **Internet → AmneziaWG** offers optional installation and updates of the SHA-256 pinned LiuTangLei ARM64 build and a return to the official client. Release v1.106.4-r4 uses base 1.106.4. Downgrades require explicit consent and confirmed disabled Tailnet Lock.
- Generate, import or export JSON profiles and try AmneziaWG 3.1. The panel attempts to revert unconfirmed changes after 120 seconds. The transport applies to the whole node and peers need a compatible profile. [Guide](README.md)

## 1.8.0

**Русский**

- Убраны AWG и сторонний канал обновлений. Панель использует официальный Tailscale. Для замены сторонней сборки с тем же номером версии есть отдельная команда `tailscalekeen restore-official-client`. При замене клиента VPN кратковременно отключится.
- В главном меню появились **Файлы**. Можно посмотреть входящие Taildrop и путь к папке, скачать файл, переслать его с роутера или отправить новый с телефона и компьютера.
- Обновлена обработка правил netfilter и маршрутов при работе рядом с XKeen, XKeen WebUI и ZeroTier. Для HydraRoute Neo и NeoFit проверено сохранение соседних правил на стенде с имитацией цепочек и меток. Границы проверки описаны в [инструкции](README.ru.md).

**English**

- Removed AWG and the third-party update channel. The panel uses official Tailscale. Run `tailscalekeen restore-official-client` to replace a third-party build with the same version number. Replacing the client briefly interrupts VPN connectivity.
- Open **Files** to view Taildrop items and their directory, download or forward a received file, or send a new file from a phone or computer.
- Refined netfilter and routing rule handling alongside XKeen, XKeen WebUI and ZeroTier. Tests for HydraRoute Neo and NeoFit used simulated chains and marks to check preservation of neighbouring rules. See the [compatibility notes](README.md).

## 1.7.1

**Русский.** В «Клиенте и панели» для Tailscale-AWG снова доступна кнопка **Проверить обновления**. Панель показывает полную версию с ревизией, проверяет отдельный канал LiuTangLei и даёт ссылку на изменения. Установка требует подтверждения и сверки обоих файлов с закреплёнными SHA-256. При ошибке проверки после перезапуска панель пытается восстановить предыдущий клиент и состояние. Обычный канал Tailscale не подменяет AWG.

**English.** **Check for updates** is available for Tailscale-AWG under **Client and panel**. The panel shows the full revision and checks the separate LiuTangLei release channel with links to release notes. Installation requires confirmation and both pinned SHA-256 hashes. If checks fail after restarting, the panel attempts to restore the previous client and state. The official Tailscale channel cannot replace AWG.

## 1.7.0

**Русский.** В разделе «Клиент и панель» появился транспорт AmneziaWG 3.1 внутри Tailscale. Для ARM64 доступна отдельная установка совместимого клиента LiuTangLei. Панель проверяет контрольные суммы, сохраняет предыдущий клиент и проверяет регистрацию после замены. WireGuard остаётся включённым до отдельного подтверждения. Для AWG можно создать или импортировать общий JSON. Если не подтвердить связь за 120 секунд, панель попытается вернуть прежний режим.

В режиме «Все подсети Tailscale» фильтр учитывает выходной интерфейс. Если более приоритетное правило уже выбрало ZeroTier для того же адреса, панель сохраняет этот путь.

**English.** Client and panel now supports AmneziaWG 3.1 inside Tailscale. The optional LiuTangLei ARM64 client installer verifies pinned checksums, backs up the previous client and checks its registration after replacement. WireGuard remains active until you explicitly switch. Generate or import a shared JSON profile for AWG. The panel attempts to restore the previous transport if you do not confirm within 120 seconds.

All subnets now respects an earlier routing decision that sends overlapping addresses through another interface such as ZeroTier.

## 1.6.0

**Русский.** В «Доступе устройств» для каждого клиента можно выбрать все текущие и будущие подсети Tailscale, сети определённых узлов или отдельные подсети вручную. Можно также закрыть клиенту доступ через Tailscale. Режим «Все подсети» следует за одобренными маршрутами IPv4 и исключает локальные сети роутера и маршрут по умолчанию. При обновлении сохраняются прежние разрешения, в том числе сочетания ручных подсетей и выбранных узлов.

**English.** Device access now lets each client follow all current and future Tailscale subnets, follow specific peers, or use a manual subnet list. You can also block a client's access through Tailscale. All subnets follows approved IPv4 routes and excludes the router's local networks and the default route. Existing rules keep their permissions on upgrade, including combinations of manual subnets and peer grants.

## 1.5.0

**Русский.** В разделе «Доступ устройств» теперь можно выбрать телефон или другой узел Tailscale как источник подсетей для конкретного клиента Keenetic. Панель показывает активные IPv4-сети, подхватывает новые маршруты и снимает автоматические разрешения при их отзыве. Ручные правила сохраняются отдельно. Добавлены предварительный просмотр изменений, удаление последнего правила с подтверждением и команды SSH для проверки и применения.

**English.** Device access can now follow a phone or another Tailscale peer for each Keenetic client. The panel displays active IPv4 subnets, picks up newly approved routes and removes withdrawn automatic grants. Manual grants stay separate. Review source changes, confirm removal of the last rule or use the new SSH commands to preview and apply a policy.

## 1.4.4

**Русский.** Перед откатом обновлятор проверяет, что новая служба остановилась. При сбое остановки сохраняются обе версии панели. Если исполняемый файл заменили при работающей службе, сценарий управления сохраняет PID процесса и сообщает причину ошибки.

**English.** The updater verifies that the new service has stopped before rolling back. If it cannot stop the service, it keeps both installations. The service script preserves the running process ID and reports an error if its executable was replaced while it was running.

## 1.4.3

**Русский.** Язык выбирается на странице входа. Ссылка на проект GitHub доступна внизу панели. В уведомлениях об обновлениях появились ссылки на список изменений.

**English.** Choose the language on the sign-in screen. The panel footer links to the GitHub project. Update notices include release notes links.

## 1.4.2

**Русский.** Язык можно выбрать в списке под кнопкой входа. Выбор сохраняется в браузере. Удаление разрешений из политики LAN сохраняется, даже когда один из ранее настроенных маршрутов недоступен. Панель проверяет маршруты для новых разрешений.

**English.** Select your language below the sign-in button. The browser remembers your selection. You can revoke LAN permissions while an existing subnet route is unavailable. The panel checks routes for newly granted access.

## 1.4.1

**Русский.** Внешний Exit Node можно выбрать при включённом доступе из LAN. Правила для устройств и сегментов продолжают действовать. Если маршрут к защищённой IPv4-подсети пропадает, подключение к ней приостанавливается до восстановления маршрута.

**English.** You can select an external exit node while the LAN access policy is active. Device and segment rules still apply. If the route to a protected IPv4 subnet disappears, access to that subnet pauses until the route returns.

## 1.4.0

**Русский.** После входа панель проверяет стабильные версии Tailscale и TailscaleKeen. В системном мониторе для каждого доступного обновления показаны установленная и новая версии. Кнопка открывает просмотр изменений перед установкой. Если источник обновлений недоступен, монитор и проверка второго компонента продолжают работать.

**English.** After sign-in, the panel checks the stable releases of Tailscale and TailscaleKeen. The system monitor shows the installed and available versions for each update. Its button opens a review before installation. If one release source is unavailable, the monitor and the other component's check remain available.

## 1.3.1

**Русский.** В шапке осталось название TailscaleKeen. На телефоне адреса и действия клиентов помещаются на экране, а длинные имена устройств и подсетей переносятся. Улучшены навигация с клавиатуры, вход, диалоги и отображение панели при включённой в системе повышенной контрастности. Светлая и тёмная темы сохраняют оформление Keenetic / Netcraze.

**English.** The header now shows TailscaleKeen. On narrow screens, device addresses and actions fit within the page, and long names wrap. This release improves keyboard navigation, sign-in, dialogs and support for increased system contrast. The light and dark themes retain the Keenetic / Netcraze styling.

## 1.3.0

**Русский.** Веб-панель, CLI, обновлятор и управление маршрутами перенесены на Go. Новая установка работает без Python. При обновлении из 1.2.0 сохраняются учётная запись панели, привязка Tailscale, порт, заметки и правила доступа. Доступ из LAN, выход через XKeen и интеграция OpkgTun управляются из прежнего интерфейса на русском и английском.

**English.** The web UI, CLI, updater and router operations now use one native Go executable. A fresh installation runs without Python. Upgrading from 1.2.0 reuses the panel login, Tailscale identity, port, notes and access rules. The Russian and English interfaces retain LAN access controls, XKeen exit selection and OpkgTun management.

## 1.2.0

**Русский.** Веб-сервер панели перенесён на Go. Добавлен переключатель русского и английского языка на странице входа и в панели. Существующие настройки, учётная запись и регистрация Tailscale используются при обновлении. Для отдельных операций с роутером по запросу запускаются существующие модули Python. Подробные инструкции доступны на обоих языках.

**English.** The panel now runs a Go web server. Switch between English and Russian on the sign-in screen or inside the panel. Upgrading reuses your account, configuration and Tailscale registration. Router administration helpers use Entware Python on demand. Both languages have a full installation, configuration and removal guide.

## 1.1.10

- Установщик и обновление панели исправляют две распознанные версии старой интеграции KGTS: метаданные политики читаются через локальную CLI без зависимости от закрытого RCI; `restart` останавливает прежний процесс перед запуском нового.
- Перед миграцией проверяются версии скриптов и текущая политика. Сохраняются отдельные копии, возможен откат и восстановление прерванной операции. Неизвестные или изменённые администратором скрипты автоматически не переписываются. Исправленный скрипт работает самостоятельно, без импорта панели.
- До создания первого аккаунта проверка прав использует файл состояния первоначальной настройки. Отсутствие ещё не созданного файла пароля больше не вызывает ложное предупреждение о правах доступа.

## 1.1.9

- Установщик регистрирует Tailscale как подключение OpkgTun в KeeneticOS, в том числе при установке панели поверх совместимого клиента. Уже настроенные подключения сохраняются.
- В разделе «Подключение Keenetic» появились проверка текущего состояния и кнопка создания отсутствующего подключения. Если работающий Tailscale уже использует этот туннель, панель предупреждает о коротком перерыве, затем проверяет восстановление клиента.
- При наличии основного WAN с более высоким приоритетом новое подключение появляется в «Приоритетах подключений» с минимальным приоритетом 1.

## 1.1.8

- Окно обновления показывает результат после перезапуска панели и до повторного входа. При успехе видна установленная версия, при откате или ошибке — итог операции. Сообщение можно закрыть после прочтения.

## 1.1.7

- При прерывании изменения доступа LAN панель восстанавливает последнюю сохранённую политику. Исправлена проверка маршрутов к одному IPv4-адресу (`/32`).
- При совместной работе сегментов LAN и Exit Node ограничения устройств проверяются перед общими правилами пересылки. Интеграция проверяет таблицу правил один раз для каждого семейства адресов и записывает файл состояния при изменениях.
- Редактор предупреждает о несохранённом выборе при обновлении страницы. Если администратор уже изменил правила в другой вкладке, панель предлагает перечитать их перед сохранением.
- При восстановлении настроек клиента панель проверяет совместимость с действующими правилами LAN. Ошибка фоновой проверки одного компонента больше не прерывает восстановление остальных.
- При обновлении панели проверяется адрес, на котором она действительно слушает. После успешного обновления браузер загружает новый интерфейс. Установщик клиента распаковывает и проверяет исполняемые файлы частями, что уменьшает расход памяти.
- При повреждении файла учётной записи панель сохраняет его для восстановления администратором. При входе в другую сеть панель проверяет, какой сервер управления использует клиент.

## 1.1.6

- Выбирайте один или несколько сегментов Keenetic по имени и IPv4-подсети. Список устройств показывает клиентов выбранных сегментов.
- Можно разрешить доступ всему выбранному сегменту или указать отдельные подсети для каждого устройства. Существующие правила продолжают работать после обновления панели.

## 1.1.5

- Настройка перенесена в отдельный раздел «Доступ устройств». Основной экран показывает устройство и его подсети.
- Выбор из Keenetic открывается в отдельном окне с поиском по имени, IP или MAC. Сетевые поля собраны в дополнительных настройках.

## 1.1.4

- Настройки доступа показывают отдельный список разрешённых подсетей для каждого устройства. Устройство можно выбрать из списка клиентов LAN или добавить по IPv4 и MAC.
- Правила 1.1.3 открываются в редакторе с прежним доступом к каждой разрешённой подсети.

## 1.1.3

- В разделе «Подсети и DNS» добавлены правила доступа к удалённым IPv4-подсетям для отдельных устройств или всего LAN-сегмента.

## 1.1.2

- В списке клиентов IPv6 показан второй строкой под IPv4 меньшим приглушённым шрифтом, по образцу Keenetic.
- У каждого адреса своя кнопка копирования. Клиенты с единственным IPv4 или IPv6 показываются без пустой строки.
- В инструкции пояснено отличие штатного индикатора OpkgTun от состояния клиента Tailscale.

## 1.1.1

- Раздел «Устройства» переименован в «Клиенты»; у группы «Локальная сеть» значок Wi-Fi по образцу Keenetic.
- Рядом с отображаемым IP добавлена компактная кнопка копирования. Поддерживаются IPv4/IPv6, клавиатура и обычный HTTP без Clipboard API.
- MAC-адреса удалённых клиентов не выводятся: Tailscale не передаёт их в статусе узлов. Локальные LAN MAC не подставляются вместо них.

## 1.1.0

- Диагностика состояния компонентов, прав доступа и ресурсов; скачиваемый отчёт по строгому списку полей без адресов, имён, сервера, заметок, журналов и ключей.
- Проверка туннеля WireGuard через TSMP для известных узлов сети.
- Анонимные сессии больше не вытесняют авторизованного администратора; устаревшие адреса не накапливаются в ограничителе попыток входа.
- Отмена и истечение предварительного просмотра удаляют ключ регистрации из ожидающего действия; число планов ограничено, записи сериализованы.
- Настройки повторно проверяются после получения блокировки непосредственно перед выполнением операции.
- Ошибки записи/очистки заданий и отказ запуска потока освобождают блокировку следующих операций.
- Закрытые права журнала устанавливаются с момента создания; запись и ротация журнала сериализованы.
- Условная загрузка статики ETag/304; API остаётся no-store. Ограничено ожидание ответа браузером и устранены повторные параллельные входы при истечении сессии.


## 1.0.2

- Вверху раздела «Клиент и панель» постоянно видны две отдельные кнопки: «Обновить WebUI TailscaleKeen» и «Обновить клиент Tailscale».
- Каждая кнопка проверяет свой компонент и показывает подтверждение перед установкой; скрытых кнопок обновления больше нет.
- Проверка актуальности клиента учитывает версию CLI, файл daemon и версию работающего daemon.

## 1.0.1

- Проверка свободного места до замены панели и установки клиента: 64 МБ для панели, 240 МБ для нового клиента.
- При проверке установленного клиента учитываются версии обоих файлов: `tailscale` и `tailscaled`. Несовпадающая пара восстанавливается проверенным обновлением.
- В установщике и самообновлении учитывается реальный путь `/opt`, в том числе размещение на символической ссылке.
- Дополнительные проверки, что при нехватке места установка останавливается до загрузки бинарного архива и записи кода.

## 1.0.0

Первый публичный выпуск TailscaleKeen для Entware ARM64.

- Подключение Tailscale/Headscale, устройства, Exit node, маршруты, DNS и OpkgTun.
- Для чистых установок: выбор свободного TUN, собственная интеграция NDM/firewall с проверкой конфликтов и защитой штатной LAN. Существующие обработчики сохраняются.
- Выбор выхода собственного Exit node через WAN/политику VPN/совместимый XKeen.
- Русский интерфейс с двумя темами, карточками устройств, заметками и трафиком КБ/МБ/ГБ.
- Независимый аккаунт первого входа; сброс логина и пароля через SSH, проверка нового порта.
- Установка и полное локальное удаление одной командой.
- Обновление панели из фиксированного GitHub Releases с SHA256, манифестом, проверкой запуска и откатом.
- Официальный стабильный Tailscale ARM64 обновляется отдельно, с сохранением идентичности.
- Ограничение истории заданий и правильная сортировка по времени.
- Атомарная запись JSON с закрытыми правами с момента создания временного файла.
- В публичный дистрибутив включаются только разрешённые файлы; примеры и тесты используют вымышленные настройки.
