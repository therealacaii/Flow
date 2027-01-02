<h1 align="center">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="Docs/images/flow-banner.png">
    <img src="Docs/images/flow-banner.gif" width="100%" alt="Flow для macOS и Linux на ARM64 и x86_64. Часть соединений идёт через VPN, остальные — напрямую.">
  </picture>
</h1>

<p align="center">
  <strong>Выбирайте, какие приложения и сайты пойдут через VPN.</strong><br>
  Следите за расходом трафика, ограничивайте скорость и задавайте квоты.
</p>

<p align="center">
  <a href="#установка">Скачать Flow</a>
  · <a href="Docs/Руководство%20Flow.md">macOS</a>
  · <a href="linux/README.md">Linux</a>
  · <a href="Docs/reports/README.md">Отчёты</a>
  · <a href="README.en.md" lang="en">English</a>
</p>

## Установка

В [выпуске 2.7.2](https://github.com/therealacaii/Flow/releases/tag/v2.7.2) доступны Flow для macOS 2.7.2 (59) и экспериментальная версия для Linux 0.1.0-2. Для подключения нужен ваш VPN-сервер или подписка.

> **Linux — только для изолированных испытаний.** До установки фильтра в системном режиме трафик может идти напрямую. Фильтр может прервать удалённый доступ. Обеспечьте доступ к локальной консоли и прочитайте [инструкцию по восстановлению сети](linux/recovery.md).

| Система | ARM64 | x86_64 |
|---|---|---|
| macOS 15 Sequoia и новее | [Apple Silicon · DMG](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-2.7.2.dmg) | [Intel · DMG](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-2.7.2-x86_64.dmg) |
| Ubuntu 24.04 / 26.04 LTS, Debian 13 | [arm64 · DEB](https://github.com/therealacaii/Flow/releases/download/v2.7.2/flow_0.1.0-2_arm64.deb) | [amd64 · DEB](https://github.com/therealacaii/Flow/releases/download/v2.7.2/flow_0.1.0-2_amd64.deb) |
| Fedora Workstation 45 | [aarch64 · RPM](https://github.com/therealacaii/Flow/releases/download/v2.7.2/flow-0.1.0-2.aarch64.rpm) | [x86_64 · RPM](https://github.com/therealacaii/Flow/releases/download/v2.7.2/flow-0.1.0-2.x86_64.rpm) |

Перед установкой сверьте [SHA-256](https://github.com/therealacaii/Flow/releases/download/v2.7.2/checksums.sha256). Если сумма отличается, не открывайте файл.

**macOS.** Перетащите Flow из DMG в «Программы», запустите оттуда и нажмите **↑↓** в строке меню. Подпись приложения локальная (ad hoc), нотариализации Apple нет. [Gatekeeper может заблокировать запуск](https://support.apple.com/ru-ru/102445).

**Linux.** Выберите один полный пакет `flow` из таблицы и [установите его через apt или dnf](linux/README.md). Пакеты без подписи издателя. Запускайте окно GTK 4 и `flowctl` от обычного пользователя. Закрытие окна оставляет подключение активным. Для сервера без графической оболочки есть `flow-headless`.

<details>
<summary><strong>Как проверить загрузку и происхождение файла</strong></summary>

Откройте каталог загрузок в терминале и укажите имя своего файла. Команда `shasum` выведет его SHA-256, а [GitHub CLI](https://cli.github.com/) проверит аттестацию.

```sh
file=Flow-2.7.2.dmg
shasum -a 256 "$file"
gh attestation verify "$file" --repo therealacaii/Flow \
  --source-digest be2a1c671b3e789ba5e8da1badc39681532d8265 \
  --signer-workflow therealacaii/Flow/.github/workflows/check.yml
```

Для Linux можно использовать `sha256sum "$file"`. Аттестация связывает файл с коммитом и процессом сборки. Подлинность издателя она не подтверждает.

</details>

## Выберите, что пойдёт через VPN

**На Mac** выберите «Отдельные сайты и приложения». Через VPN пойдут выбранные соединения. Остальной трафик Mac идёт напрямую.

- **Для приложения.** Отправьте Telegram через основной сервер, а браузер и приложения для звонков оставьте на прямом соединении.
- **Для сайта.** Выберите сервер офиса для `portal.example.org`. Правило охватит и поддомены портала во всех браузерах.
- **Для сайта в одном браузере.** Уточните правило для Safari. В другом браузере тот же портал откроется напрямую, если для него нет других правил.

<details>
<summary><strong>Как настроить VPN только для рабочего портала в Safari</strong></summary>

1. Нажмите **↑↓** в строке меню, откройте **VPN** и выберите **«Добавить сервер или подписку…»**. Вставьте ссылку от провайдера.
2. В разделе **VPN** выберите **«Отдельные сайты и приложения»** и раскройте **«Правила для VPN»**.
3. Введите адрес портала в поле **«Домен или ссылка»**, нажмите **«Добавить сайт»** и выберите сервер офиса.
4. Под названием сайта нажмите **«Уточнить приложение…»** и выберите Safari.
5. Нажмите **«Проверить правило»**, укажите сайт и браузер. Сравните **«По сохранённым правилам»** и **«По черновику»**. При активном подключении проверьте также **«По действующим правилам»**. Повторите проверку с другим браузером.
6. Нажмите **«Сохранить»** и подключите VPN. Правило действует для новых соединений.

</details>

![macOS: выбор сервера и маршрутов для двух сайтов на демонстрационных данных](Docs/images/vpn-routing.png)

**На Linux** начните с локального прокси. Импортируйте сервер, включите прокси и укажите его адрес в одной программе. По умолчанию это `127.0.0.1:1080`. Проверьте нужный сайт в этой программе. Остальные приложения продолжат использовать прежние маршруты.

![Linux: локальный прокси для настроенных приложений, пример с сервером Berlin](Docs/images/linux-vpn.png)

[Перенос правил между Mac и Linux](linux/routes.md) сохраняет порядок и условия. В файле остаются домены и IP-сети. Пароли, ключи и подписки в него не входят. После импорта выберите местные приложения и серверы, проверьте черновик и сохраните его.

## Узнайте, какое приложение занимает канал

Откройте **«Трафик» → «Сейчас»** для скорости приёма и отдачи. Для графика расхода и сравнения с предыдущим интервалом выберите **«Сегодня»**, **«7 дней»**, **«30 дней»** или **«Свой период»**. Пропуск на графике означает, что измерений нет.

![Linux: график приёма и отдачи за минуту и выбор периода](Docs/images/linux-traffic.png)

**Перед видеозвонком** ограничьте скорость загрузки в другом приложении, например на 15 минут. Когда срок истечёт, ограничение перестанет действовать. Если раздаёте интернет с телефона, задайте дневную или месячную квоту. На Mac сроки квот зависят от местного времени, на Linux — от UTC.

В Linux для правил приложений и квот используйте локальный прокси или [экспериментальный туннель с контролем трафика](linux/recovery.md#туннель-с-контролем-трафика). Он рассчитан на одного пользователя. [Сравнить режимы](Docs/quality/COMPATIBILITY.md).

<details>
<summary><strong>Панель Mac и замер трафика за один звонок</strong></summary>

Нажмите **↑↓** в строке меню. На панели видны активные приложения и скорости. Отсюда можно подключить VPN или открыть «Трафик».

<p align="center">
  <a href="Docs/images/menu-bar.png"><img src="Docs/images/menu-bar.png" width="300" alt="Панель Flow в строке меню: скорость приёма и отдачи"></a>
</p>

**Чтобы узнать расход за один звонок на Mac**, нажмите **«Замерить действие»** в разделе **«Трафик»**, выберите приложение и начните замер. Завершите его после звонка.

![История трафика в Flow: график и расход по приложениям](Docs/images/traffic-history.png)

Если сайт или почта недоступны, откройте **«Диагностику»**. Flow проверит DNS и соединение, покажет сетевой интерфейс и позволит сравнить результат с сохранённым эталоном.

</details>

*На иллюстрациях — демонстрационные данные. Кадры Linux подготовлены из виджетов GTK. На Mac показана прежняя раскладка: в 2.7.1 раздел «Трафик» назывался «История».*

<details>
<summary><strong>Как обновить Flow на Mac и сохранить настройки</strong></summary>

Перед заменой приложения выберите **«Выйти»** в старой версии. На том же Mac в той же учётной записи сохраняются подписки, правила VPN, ограничения и настройки.

Начиная с 2.7.0 Flow также переносит настройки и профили из 2.5.x, если ещё нет новых данных. При первом открытии VPN macOS может запросить доступ к Связке ключей. Старые файлы сохраняются. История трафика до смены идентификатора в 2.6.0 остаётся в прежней папке.

</details>

## Кто видит данные

История и сохранённые профили остаются на вашем устройстве. Сетевые запросы зависят от включённых функций: например, при проверке обновлений Mac обращается к GitHub, при обновлении подписки к её провайдеру. Данные, сроки хранения и доступные настройки описаны в [политике конфиденциальности](PRIVACY.md).

На Linux запись истории приложений выключена по умолчанию. Если её включить, Flow сохраняет пути программ и объёмы трафика локального прокси на 30 дней. Системный туннель меняет DNS, маршруты и фильтрацию всего компьютера через `flow-netd` с разрешения polkit.

На Mac права администратора нужны для настройки системного туннеля, а расширение Mitmproxy Redirector — для ограничения трафика выбранных приложений.

При обновлении подписки её провайдер получает постоянный идентификатор, тип устройства и версию macOS. Заголовок `User-Agent: Potok/2.2` сохранён для совместимости с провайдерами подписок. При подборе адресов для правила Flow загружает через VPN страницу и связанные ресурсы. [Кто видит эти данные и как посмотреть соединения на своём Mac](Docs/traffic-and-vpn.md#кто-видит-данные).

## Безопасность и отчёты

**2.7.2 (59):** [отчёт, исходники и архив аудитов](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-report-2.7.2-59.zip) · [SHA-256](https://github.com/therealacaii/Flow/releases/download/v2.7.2/checksums.sha256) · [состав сборки (SBOM)](https://github.com/therealacaii/Flow/releases/download/v2.7.2/sbom.cdx.json) · [сборка](https://github.com/therealacaii/Flow/actions/runs/53206498870) · [публикация](https://github.com/therealacaii/Flow/actions/runs/53215698820).

[![Flow checks](https://github.com/therealacaii/Flow/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/therealacaii/Flow/actions/workflows/check.yml)
[![Linux](https://github.com/therealacaii/Flow/actions/workflows/linux.yml/badge.svg?branch=main)](https://github.com/therealacaii/Flow/actions/workflows/linux.yml)
[![Security](https://github.com/therealacaii/Flow/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/therealacaii/Flow/actions/workflows/security.yml)
[![CodeQL](https://github.com/therealacaii/Flow/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/therealacaii/Flow/actions/workflows/codeql.yml)

Значки показывают состояние `main`. Для отчёта о выпуске распакуйте ZIP и откройте `2.7.2-59/index.html`. Тесты Intel выполнялись через Rosetta, Linux — в контейнерах. [В описании выпуска](https://github.com/therealacaii/Flow/releases/tag/v2.7.2) перечислены ограничения и открытые предупреждения CodeQL. Независимого внешнего аудита не было.

- Локальная сборка **58**: [внутренний отчёт](Docs/reports/2.7.2-58/index.html) · [версии отчётов](Docs/reports/README.md) · [результаты тестов](Docs/reports/2.7.2-58/test-results.json). Её измерения и контрольные суммы относятся только к локальным файлам.
- [Безопасность](SECURITY.md) · [Внутренний аудит](Docs/security/SECURITY-AUDIT.md) · [Изменения](Docs/security/SECURITY-CHANGELOG.md) · [Архитектура](Docs/security/SECURITY-ARCHITECTURE.md) · [Модель угроз](Docs/security/THREAT-MODEL.md) · [Сетевые испытания](Docs/security/NETWORK-SAFETY.md).
- [Какие данные обрабатывает Flow](PRIVACY.md) · [Схемы соединений в HTML](Docs/reports/2.7.2-58/index.html#dataflow) · [Как сообщить о проблеме](Docs/security/RESPONSIBLE-DISCLOSURE.md).
- [Как проверить сборку](Docs/quality/REPRODUCIBLE-BUILDS.md) · [Зависимости и лицензии](Docs/security/DEPENDENCIES.md).
- [Производительность](Docs/quality/PERFORMANCE.md) · [Совместимость](Docs/quality/COMPATIBILITY.md) · [Как повторить тесты](Docs/quality/TESTING.md).

English: [Security](SECURITY.en.md) · [Privacy](PRIVACY.en.md) · [Internal audit](Docs/security/SECURITY-AUDIT.en.md) · [Threat model](Docs/security/THREAT-MODEL.en.md) · [Verify a build](Docs/quality/REPRODUCIBLE-BUILDS.en.md).

## Документация

- [Руководство для Mac](Docs/Руководство%20Flow.md) · [Руководство для Linux](linux/README.md) · [Команды flowctl](linux/commands.md).
- [Учёт трафика и маршрутизация](Docs/traffic-and-vpn.md) — как Flow считает байты, когда действует квота и какой трафик защищает Kill switch.
- Сборка из исходников: [macOS](Docs/build.md) · [Linux](linux/build.md).

## Лицензия

Собственный код Flow распространяется по [лицензии MIT](LICENSE). У встроенных компонентов, включая sing-box и Xray, свои лицензии. Уведомления и сведения об исходниках VPN-ядер входят в пакет приложения.
