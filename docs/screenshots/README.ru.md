# Скриншоты TailscaleKeen

[Инструкция](../../README.ru.md) · [Screenshots in English](README.md)

Карта сети снята в TailscaleKeen 1.11.1. Раздел «Порты и сервисы» снят в Chrome на TailscaleKeen 1.10.0, остальные разделы на версии 1.3.1. Имена устройств, домены, адреса и записи журналов вымышлены. Версии клиента и результаты проверок приведены для примера. Нажмите на снимок, чтобы открыть его в полном размере.

- [Монитор и устройства](#monitor)
- [Подсети, DNS и права устройств](#routing)
- [Выход в интернет и подключение Keenetic](#internet)
- [Клиент, обновления и обслуживание](#client)
- [Вход, порт панели и оформление](#account)
- [Диагностика, журналы и резервные копии](#diagnostics)

## Порты и сервисы

[Инструкция с примерами](../client-coverage.ru.md)

| Переадресация на роутере | Именованный сервис |
| --- | --- |
| [![Пример правила Serve](ru/ports.png)](ru/ports.png) | [![Пример Tailscale Services](ru/services.png)](ru/services.png) |

<a name="monitor"></a>

## Монитор и устройства

На главном экране видны состояние туннеля и последние операции. В карточке отдельного узла можно указать адрес веб-интерфейса и оставить заметку.

**Системный монитор**

[![Системный монитор](ru/overview.png)](ru/overview.png)

**Карта сети в TailscaleKeen 1.11.1**

[![Карта сети в TailscaleKeen 1.11.1](ru/network-map.png)](ru/network-map.png)

<details>
<summary>Клиенты сети Tailscale</summary>

[![Клиенты сети Tailscale](ru/peers.png)](ru/peers.png)

</details>

<details>
<summary>Карточка устройства, веб-адрес и заметки</summary>

[![Карточка устройства, веб-адрес и заметки](ru/device-card.png)](ru/device-card.png)

</details>

<a name="routing"></a>

## Подсети, DNS и права устройств

Роутер может объявлять свои подсети и принимать маршруты от других узлов. Доступ к удалённым подсетям задаётся для отдельных устройств или для всех устройств выбранных сегментов Keenetic.

**Доступ отдельного устройства к подсетям**

[![Доступ отдельного устройства к подсетям](ru/lan-access.png)](ru/lan-access.png)

<details>
<summary>Выбор устройства из списка Keenetic</summary>

[![Выбор устройства из списка Keenetic](ru/lan-picker.png)](ru/lan-picker.png)

</details>

<details>
<summary>Ручное добавление устройства по IPv4 и MAC</summary>

[![Ручное добавление устройства по IPv4 и MAC](ru/lan-manual-device.png)](ru/lan-manual-device.png)

</details>

<details>
<summary>Общий доступ для устройств выбранных сегментов</summary>

[![Общий доступ для устройств выбранных сегментов](ru/lan-segment-access.png)](ru/lan-segment-access.png)

</details>

<details>
<summary>Маршруты подсетей и DNS</summary>

[![Маршруты подсетей и DNS](ru/routes.png)](ru/routes.png)

</details>

<a name="internet"></a>

## Выход в интернет и подключение Keenetic

Здесь выбирают узел выхода и политику трафика. Экран подключения KeeneticOS показывает, зарегистрирован ли интерфейс OpkgTun.

**Выход в интернет и политики Exit node**

[![Выход в интернет и политики Exit node](ru/exit.png)](ru/exit.png)

<details>
<summary>Подключение Tailscale в KeeneticOS</summary>

[![Подключение Tailscale в KeeneticOS](ru/native.png)](ru/native.png)

</details>

<details>
<summary>Параметры регистрации туннеля OpkgTun</summary>

[![Параметры регистрации туннеля OpkgTun](ru/native-setup.png)](ru/native-setup.png)

</details>

<a name="client"></a>

## Клиент, обновления и обслуживание

В этих формах настраивают клиент, выбирают сервер управления, проверяют версии Tailscale и панели и видят результат обновления.

**Параметры клиента и подключение к сети**

[![Параметры клиента и подключение к сети](ru/system-connection.png)](ru/system-connection.png)

<details>
<summary>Обновления клиента и панели</summary>

[![Обновления клиента и панели](ru/system-updates.png)](ru/system-updates.png)

</details>

<details>
<summary>Подтверждение обновления панели</summary>

[![Подтверждение обновления панели](ru/panel-update-result.png)](ru/panel-update-result.png)

</details>

<details>
<summary>Управление панелью и удаление</summary>

[![Управление панелью и удаление](ru/system-maintenance.png)](ru/system-maintenance.png)

</details>

<a name="account"></a>

## Вход, порт панели и оформление

При первом запуске создайте учётную запись панели. После входа можно сменить пароль, проверить новый порт и выбрать тему оформления.

**Первый запуск и создание учётной записи**

[![Первый запуск и создание учётной записи](ru/first-sign-in.png)](ru/first-sign-in.png)

<details>
<summary>Вход в панель</summary>

[![Вход в панель](ru/sign-in.png)](ru/sign-in.png)

</details>

<details>
<summary>Учётная запись и порт панели</summary>

[![Учётная запись и порт панели](ru/system-access.png)](ru/system-access.png)

</details>

<details>
<summary>Проверка нового порта панели</summary>

[![Проверка нового порта панели](ru/port-trial.png)](ru/port-trial.png)

</details>

<details>
<summary>Настройки оформления и тёмная тема</summary>

[![Настройки оформления и тёмная тема](ru/appearance-dark.png)](ru/appearance-dark.png)

</details>

<a name="diagnostics"></a>

## Диагностика, журналы и резервные копии

Здесь можно проверить связь с узлом, открыть журнал панели или клиента и посмотреть, какие настройки вернёт резервная копия.

**Диагностика сети и устройств**

[![Диагностика сети и устройств](ru/diagnostics.png)](ru/diagnostics.png)

<details>
<summary>Проверка состояния панели и клиента</summary>

[![Проверка состояния панели и клиента](ru/health.png)](ru/health.png)

</details>

<details>
<summary>Журнал событий панели</summary>

[![Журнал событий панели](ru/logs.png)](ru/logs.png)

</details>

<details>
<summary>Журнал клиента Tailscale</summary>

[![Журнал клиента Tailscale](ru/logs-client.png)](ru/logs-client.png)

</details>

<details>
<summary>Резервные копии настроек</summary>

[![Резервные копии настроек](ru/backups.png)](ru/backups.png)

</details>

<details>
<summary>Проверка изменений перед восстановлением копии</summary>

[![Проверка изменений перед восстановлением копии](ru/restore-preview.png)](ru/restore-preview.png)

</details>
