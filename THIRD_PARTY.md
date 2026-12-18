# Сторонние материалы и обозначения

- За первоначальный Go-порт веб-панели благодарим участника enb22.ru. The initial Go port was contributed by enb22.ru under the MIT license included with the source.
- Для проверки паролей существующих учётных записей используется `golang.org/x/crypto/scrypt` с лицензией BSD-3-Clause. [Лицензия Go Authors](vendor/golang.org/x/crypto/LICENSE).
- Для разбора DNS используется `golang.org/x/net/dns/dnsmessage` под лицензией BSD-3-Clause. [Лицензия Go Authors](vendor/golang.org/x/net/LICENSE).
- Код TailscaleKeen распространяется под MIT, см. `LICENSE`.
- Шрифт Roboto распространяется под SIL Open Font License 1.1. Оригинальная лицензия и авторские уведомления включены в `web/fonts/OFL.txt`. Шрифт загружается локально, Google Fonts/CDN при открытии панели не используются.
- Tailscale — отдельный официальный клиент: [исходники и лицензии](https://github.com/tailscale/tailscale), [официальные дистрибутивы](https://pkgs.tailscale.com/stable/). Бинарники Tailscale не включены в архив панели, установщик получает их из официального источника.
- Entware: [проект](https://github.com/Entware/Entware). Панель не включает его системные пакеты.
- Компоновка и палитра интерфейса вдохновлены привычным веб-конфигуратором Keenetic/Netcraze. Проприетарные исходники, логотипы и ресурсы их прошивок не включены. Иконки — встроенные SVG проекта.
- Названия Tailscale, Keenetic и Netcraze принадлежат соответствующим правообладателям. TailscaleKeen — независимый общественный проект без заявления об официальном одобрении.

## TailscaleKeen

MIT License

Copyright (c) 2026 TailScaleKeen contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Go cryptography packages

Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
