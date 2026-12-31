# Архитектура защиты Flow

[English](SECURITY-ARCHITECTURE.en.md) · [Модель угроз](THREAT-MODEL.md)

macOS [2.7.2 (58), `CFBundleShortVersionString` и `CFBundleVersion`](../../Packaging/Info.plist) · Linux [0.1.0-2, `version` и `linux-release`](../../Cargo.toml), [`PACKAGE_VERSION`](../../Packaging/linux/notices.py).

Сплошные стрелки показывают путь данных в одном направлении. Пунктиром обозначены команды, дескрипторы и метаданные. TUN означает виртуальный сетевой интерфейс. Источники под каждой схемой относятся и к её стрелкам.

## macOS: локальный прокси

```mermaid
flowchart LR
  F[Flow] -. конфигурация через stdin .-> H[FlowVPNHost]
  H -. запуск и контроль .-> C[sing-box]
  H -. готовность .-> F
  A[Клиент] -->|HTTP или SOCKS на loopback| C
  C -->|по профилю| X[Xray] --> V[Сервер]
  C -->|если выбран Happ| Y[Локальный SOCKS Happ]
  C --> V
  C -->|прямое правило| D[Назначение]
  C -. запрос имени .-> R[Системный DNS]
```

Процессы работают с правами пользователя. Flow передаёт длину и конфигурацию по каналу ввода. Помощник проверяет принадлежность порта ядру и ответ SOCKS. При неожиданном завершении Flow обрабатывает повторный запуск. Готовность порта ничего не говорит о доступности сервера. [VPNModel.connect](../../Sources/FlowMeter/VPNModel.swift), [VPNEngine.launch, publishIfReady, unexpectedExit](../../Sources/FlowMeter/VPNEngine.swift), [owns_listener, socks_ready, supervise](../../Scripts/vpn-engine-host.c).

Вход `mixed` слушает IPv4 loopback без списка пользователей. Правила применяются к обращениям на этот порт. Клиенты могут использовать собственный DNS и открывать другие соединения вне прокси. [VPNEngine.configuration](../../Sources/FlowMeter/VPNEngine.swift).

При выборе Happ Flow проверяет подпись и Team ID стороннего процесса, ищет его локальный порт и проверяет соединение. Дальнейший маршрут зависит от Happ. [startThroughHapp](../../Sources/FlowMeter/VPNModel+Happ.swift), [isHapp, verifiedNode](../../Sources/FlowMeter/HappRelay.swift).

## macOS: TUN с временным повышением прав

```mermaid
flowchart LR
  F[Flow пользователя] -. запрос администратору .-> O[osascript]
  O -. копии и SHA-256 .-> H[FlowVPNHost root]
  F -. Unix-сокет: профиль и команды .-> H
  H -. статус .-> F
  H -. stdin .-> C[sing-box root]
  H -. домены .-> S[SCDynamicStore]
  A[Приложения] -->|выбранные маршруты| T[utun] --> C
  C --> P[Выход по правилам]
```

Когда приложение не получает подходящий Team ID, оно запрашивает разовый запуск от администратора. Скрипт копирует помощник и ядро в закрытый каталог root и сверяет SHA-256 с данными приложения. Доверие к самим эталонам зависит от происхождения сборки. [BundledTunnelLauncher.launch](../../Sources/FlowMeter/TunnelProfile.swift), [signingTeam, stageAndRun](../../Sources/FlowVPNIPC/FlowVPNIPC.swift).

## macOS: TUN через зарегистрированную службу

```mermaid
flowchart LR
  F[Flow пользователя] -. регистрация .-> M[SMAppService]
  F -. XPC: путь сокета и хеши .-> S[FlowVPNService root]
  S -. UID клиента и проверка копий .-> H[FlowVPNHost root]
  F -. Unix-сокет: профиль .-> H
  H -. состояние защиты .-> F
  H -. запуск .-> C[sing-box root]
  H -. при защите: дескриптор TUN .-> B[Резервный процесс root]
  A[Приложения] --> T[utun] --> C --> P[Выход по правилам]
```

При подходящей подписи Flow требует включённую службу. Отказ в одобрении прерывает запуск. Обе стороны XPC требуют ожидаемый идентификатор, сертификат Developer ID и совпадающую команду разработчика. Служба принимает один запуск на соединение, исключает UID 0 у клиента, берёт UID из XPC и проверяет формат пути и хешей. Для копий дополнительно проверяются подписи. [RegisteredTunnelService.requireApproval, init](../../Sources/FlowMeter/RegisteredTunnelService.swift), [listener, runTunnel](../../Sources/FlowVPNService/FlowVPNService.swift), [signingRequirement, stageAndRun](../../Sources/FlowVPNIPC/FlowVPNIPC.swift).

### Общая часть обоих способов запуска

- При включённой защите привилегированный маршрутизатор сохраняет TUN, а основной сервер обслуживает отдельный процесс пользователя за локальным прокси с аутентификацией. Это позволяет сменить основной сервер отдельно от маршрутизатора. [PreparedTunnel.init](../../Sources/FlowMeter/VPNTunnelConfig.swift), [ProtectedPrimarySession.replace](../../Sources/FlowMeter/ProtectedPrimarySession.swift), [VPNEngine.start](../../Sources/FlowMeter/VPNEngine.swift).
- Flow создаёт каталог `0700`. На Unix-сокете приложение ожидает root, помощник проверяет UID пользователя. Передача ограничена таймаутами. Помощник проверяет размер начального сообщения (до 2 МиБ), хеш, структуру и блокировку единственного системного сеанса. Он получает конфигурацию ядра, которая может содержать секреты. [TunnelControl.accept, TunnelPeer.send, TunnelPayload](../../Sources/FlowMeter/TunnelProfile.swift), [connect_tunnel, matches_digest, run_host](../../Scripts/vpn-engine-host.c).
- sing-box настраивает маршруты с учётом включённых и исключённых сетей. Полный режим задаёт DNS через HTTPS (DoH); перехват порта 53 включается при полном режиме без прямого выхода по умолчанию. В режиме IP-сетей остаётся системный DNS. Для выбранных доменов помощник регистрирует локальный резолвер. Имя самого сервера может потребовать разрешения до запуска. [bootstrapAddresses, configuration, scopedDNS](../../Sources/FlowMeter/VPNTunnelConfig.swift), [register_site_dns](../../Scripts/vpn-engine-host.c).
- Обычный сеанс завершает дочернее ядро при потере управления. При включённой защите основной и резервный процессы могут удерживать дескриптор TUN при перезапуске маршрутизатора. Ожидающие пакеты могут отбрасываться. Это ограничено охватом маршрутов. Flow различает локальную готовность, доступность сервера и подтверждение остановки. Закрытие канала после отправки профиля само по себе не подтверждает очистку. [supervise, supervise_guarded, supervisor_backup, drop_waiting_packets](../../Scripts/vpn-engine-host.c), [monitor, verifySessionEnd, holdRetainedGuard](../../Sources/FlowMeter/TunnelEngine.swift).

## macOS: ограничения приложений

```mermaid
flowchart LR
  F[Flow] -. JSON: команды и редакция правил .-> P[Python и адаптер Rust/PyO3]
  P -. состояния и наблюдения .-> F
  P -. Unix-сокет: выбор приложений .-> E[Расширение Redirector]
  A[Приложения] -->|новые потоки| E
  E -->|отдельные сокеты TCP и UDP потоков| P
  E -->|вне выборки| S[Обычная обработка macOS]
  P -. расход .-> Q[База квот]
```

Для Python-процесса Flow собирает из `mitmproxy_rs` только функции локального перенаправления и работы с потоками. Сборка сверяет SHA-256 архива фиксированной ревизии и подписывает собранный модуль ad hoc. Сам Mitmproxy Redirector и его сетевое расширение сохраняют исходную подпись и код. Перед запуском Python проверяет хеши обоих исполняемых файлов и подпись пакета. [native/build.sh](../../Backend/prepare-runtime.sh), [revision, digest, codesign](../../Backend/native/build.sh), [assemble](../../Backend/native/prepare.py), [mitmproxy_rs.local, Stream](../../Backend/native/bridge/lib.rs), [prepare_host, validate_host](../../Backend/service.py).

Адаптер открывает Unix-сокет в случайном каталоге `0700`. Для управляющего соединения он получает от ядра ОС токен аудита и проверяет подпись расширения, идентификатор и Team ID. Для каждого потока требуется тот же токен. На приём управляющего соединения и чтение начального сообщения потока отводится по 5 секунд. Размер этого сообщения ограничен 64 КиБ. [listener, control, Peer.matches, handshake](../../Backend/native/capture/src/peer.rs), [flow_capture_token, flow_capture_verify](../../Backend/native/capture/peer.c), [protected_source](../../Backend/native/prepare.py).

`ready` означает готовность Python принимать команды, `active` сообщает о запуске Redirector. `rulesSubmitted` относится к принятой редакции правил. При изменении выборки адаптер ставит её в очередь. Событие `flow` связывает конкретное наблюдение с правилом и редакцией. Провайдер не подтверждает применение всей редакции и может оставить поток без сведений о процессе на обработку macOS. [RulesModel.start, receive, send](../../Sources/FlowMeter/RulesModel.swift), [Control.open, sync_spec, rules_submitted](../../Backend/service.py), [Policy, relay](../../Backend/relay.py), [TransparentProxyProvider.startProxy, handleNewFlow](https://github.com/mitmproxy/mitmproxy_rs/blob/029c0b30bcd4d27875eeaa6c08f54dc1c919fc01/mitmproxy-macos/redirector/network-extension/TransparentProxyProvider.swift).

При остановке уже подключённого модуля Python отправляет новую выборку, которая исключает все приложения, и ждёт до 1,5 секунды подтверждения записи в сокет. Затем закрывает локальный канал, дожидается результата запуска и завершения рабочих задач, отменяет оставшиеся сеансы и закрывает базу. Таймаут записи или ошибка завершения приводят к `stopError`. Событие `stopped` отражает результат локальной остановки. Flow также ждёт выхода Python. [Control.run, open, SUBMISSION_TIMEOUT](../../Backend/service.py), [Selection.submit, Completion.wait](../../Backend/native/capture/src/submission.rs), [local_redirector, server](../../Backend/native/prepare.py), [RulesModel.start, quitStopStatus](../../Sources/FlowMeter/RulesModel.swift).

## Linux: локальный прокси

```mermaid
flowchart LR
  U[flow-ui или flowctl] -. Unix-сокет .-> F[flowd пользователя]
  F -. stdin .-> C[sing-box]
  A[Клиент] -->|SOCKS или CONNECT| R[Ретранслятор flowd]
  I[Данные сокета и процесса] -. владелец .-> R
  R -->|внутренний SOCKS с паролем| C
  C -->|по профилю| X[Xray] --> V[Сервер]
  C --> V
  C -->|прямое правило| D[Назначение]
```

Протокол управления проверяет владельца каталогов и сокета, UID собеседника, размер сообщений и сроки чтения. `flowd` получает PID клиента из ядра ОС. Проверка UID допускает другие процессы той же учётной записи. [peer_pid, receive_bounded, check_peer](../../crates/flow-protocol/src/lib.rs), [serve, accept](../../linux/flowd/src/daemon.rs).

Ретранслятор проверяет владельца локального соединения, повторно подтверждает его для зависимых от приложения ограничений и проверяет процесс ядра перед внутренней авторизацией. Резолвер ядра локальный. При сбое `flowd` ограничивает число быстрых перезапусков. В этом режиме Flow не включает системный фильтр пакетов. [identify, verify_peer](../../linux/flowd/src/identity.rs), [request, serve, login, copy](../../linux/flowd/src/relay.rs), [Launch.start, config, run](../../linux/flowd/src/engine.rs).

## Linux: системный TUN

```mermaid
flowchart LR
  F[flowd пользователя] -. D-Bus: AcquireWatched .-> N[flow-netd root]
  N -. запрос разрешения .-> P[polkit]
  N -. после разрешения: фильтр, затем TUN и маршруты .-> K[Ядро ОС и nftables]
  N -. DNS интерфейса .-> R[systemd-resolved]
  N -. TUN, отдельно TCP через OpenTransport .-> F
  F -. WatchGuard: номер сеанса .-> N
  K -. NFNLGRP_NFTABLES .-> N
  N -. канал только для чтения: EOF .-> F
  K -. NETLINK_ROUTE .-> F
  F -. TUN и конфигурация .-> C[sing-box пользователя]
  A[Приложения] --> T[flowtun0] --> C
  R -->|DNS| T
  C -->|возможен Xray| B[Мост flowd] -->|помеченный TCP| V[IP и порт сервера]
```

`flowd` отказывается работать от root. Служба `flow-netd` работает от root, а systemd ограничивает её полномочия до `CAP_NET_ADMIN`. Она проверяет эффективный UID и отправителя на системной шине. `AcquireWatched` использует те же проверки polkit, что и `Acquire`. Для `Release` также требуется разрешение polkit. `flowd` передаёт IP, порт, вид транспорта и номер сеанса. Профиль с учётными данными остаётся у пользователя. [main](../../linux/flowd/src/main.rs), [CapabilityBoundingSet](../../linux/flow-netd/flow-netd.service), [method, authorize](../../linux/flow-netd/netd.c).

**Начало фильтрации.** После команды подключения и до установки фильтра Flow наблюдатель TAP получил пакеты LLMNR (UDP/5355). Время решения polkit не записывали, источник пакетов не определяли. После разрешения polkit служба проверяет исходную сеть, локальный DNS stub и возможность подписки на события nftables. Затем она устанавливает исходящий фильтр с политикой `drop` до создания TUN. Сначала разрешены loopback, помеченный TCP-сокет root к выбранному серверу и при необходимости обнаружение соседей IPv6. После настройки маршрутов и DNS интерфейса с доменом `~.` служба добавляет разрешение для TUN. В обычном TUN ядро VPN обрабатывает DNS на порту 53 с учётом блокировок и отправляет DoH через прокси к Cloudflare. [preflight, guard_install, setup](../../linux/flow-netd/network.h), [uses_stub, dns_set, transport](../../linux/flow-netd/netd.c), [config](../../linux/flowd/src/engine.rs), [методика наблюдения](../../linux/integration/tunnel.py).

**Дескрипторы и права.** `AcquireWatched` возвращает дескриптор TUN. Если старая служба не знает этот метод, `flowd` прекращает запуск без повтора через `Acquire`. `OpenTransport` выдаёт TCP-сокет только действующему владельцу готового сеанса. Отдельный вызов `WatchGuard` с номером сеанса доступен владельцу D-Bus, а после его потери также клиенту восстановления с тем же UID. Он получает только читающий конец канала (pipe). [method, transport](../../linux/flow-netd/netd.c), [acquire, watch_guard, Guard](../../linux/flowd/src/net.rs).

**Наблюдение.** `flow-netd` подписывается на `NFNLGRP_NFTABLES` через `NETLINK_NETFILTER` до сверки фактической таблицы и сохраняет привилегированный сокет у себя. При событии, даже в другой таблице, или ошибке наблюдения служба закрывает канал. `flowd` видит конец потока (EOF) без содержимого события. За интерфейсами, адресами и маршрутами он следит отдельно через `NETLINK_ROUTE`. Обнаружение изменений может запаздывать. [arm_watch, retire_watch, wait_for_activity](../../linux/flow-netd/watch.h), [method](../../linux/flow-netd/netd.c), [Changes](../../linux/flowd/src/changes.rs).

**Подтверждение выхода.** При потере наблюдения или изменении сети `flowd` обнуляет поколение сети. При `generation = 0` прежняя проверка HTTPS недействительна. На подписку `WatchGuard` отводится до пяти попыток с растущими паузами. Если они исчерпаны, туннель может остановиться. Новое поколение требует не менее 400 мс без изменений, ответа `active` на `Check`, совпадения `GetSession` и повторной проверки событий. Статус `tunnel` требует свежего ответа HTTP на проверку HTTPS в этом поколении. Результат действует до 60 секунд. [Progress.arm, TunnelWatch.tick, Witness.confirm, run](../../linux/flowd/src/engine.rs), [Observation, observed_phase, dispatch](../../linux/flowd/src/daemon.rs).

**Восстановление.** При сбое ядра `flowd` проверяет сеть перед повторным запуском. Без работающего ядра служба может распознать сохранённый фильтр (`held`). Для статуса `blocked` при восстановлении `flowd` сверяет сеанс и заново получает канал `WatchGuard`. При потере канала он показывает `unverified` и повторяет проверку в фоне. При явном отключении служба сверяет принадлежность ресурсов, отменяет DNS интерфейса и проверяет исчезновение TUN и восстановление маршрутов перед снятием фильтра. Неполная очистка может оставить сеть заблокированной. [run](../../linux/flowd/src/engine.rs), [capability](../../linux/flowd/src/net.rs), [observe_guard, refresh_recovery](../../linux/flowd/src/daemon.rs), [state, release](../../linux/flow-netd/network.h).

## Linux: дополнительный режим managed TUN

```mermaid
flowchart LR
  T[flowtun0] --> C[Модифицированный sing-box]
  W[Наблюдение за сетью в flowd] -. поколение сети .-> G[Контроллер flowd]
  C -. Unix-сокет: адреса, имя, направление и размер .-> G
  I[Сокеты и процессы] -. приложение и группа .-> G
  G -. запрос квоты .-> Q[Учёт flowd]
  G -. разрешение и число байтов .-> C
  C -->|разрешённые данные| B[Тот же транспорт TUN]
  C -->|служебный DNS| R[DoH через прокси]
```

Сетевые права остаются у `flow-netd`. В пользовательском процессе `flowd` контроллер сверяет UID и PID ядра, актуальность сеанса, владельца потока, группу и правила. Ядро может прочитать начало потока для определения имени. Разрешение установить соединение и разрешение передать байты выдаются отдельно. Данные приложения проходят через ядро; канал контроля получает метаданные. Служебный DNS исключён из этой проверки, прочие назначения на порту 53 отклоняются. [listen, Controller.serve](../../linux/flowd/src/relay/managed.rs), [Begin, authorize, grant](../../linux/engines/gate_linux.go).

Для режима нужен специальный тип входа. Несовместимое ядро не должно перейти на обычный TUN. Неизвестный владелец или неверный ответ контроллера прерывает допуск. [config, managed_tun_requires_a_compatible_controller_and_pins_udp_destinations](../../linux/flowd/src/engine.rs), [Controller.serve](../../linux/flowd/src/relay/managed.rs), [TestInvalidOrAmbiguousGrantIsTerminal](../../linux/engines/gate_linux_test.go).

## Хранилища и доступ к метаданным

| Граница | Данные и права |
|---|---|
| macOS | Flow шифрует профили и кеш проверок с AES-GCM. Новый ключ в Связке ключей доступен при разблокировке на этом устройстве. Для старого хранилища предусмотрен отдельный ключ. [readSnapshot, publish, keychainKey, saveProbeCache](../../Sources/FlowMeter/VPNStore.swift) |
| Linux | При сохранении `flowd` передаёт импорт через `secret-tool` в Secret Service. В настройках остаётся ссылка. При недоступном хранилище сохранение завершается ошибкой. Права на файлы настроек проверяются отдельно. [Settings, validate_file, remember, unlock](../../linux/flowd/src/store.rs) |
| История | Счётчики и сведения о приложениях хранятся отдельно от профилей. На Mac источником служит `nettop`, на Linux архив принимает замеры интерфейсов и счётчики при включённом учёте. [netTop, processRow](../../Sources/FlowMeter/TrafficSource.swift), [sqlite3_open_v2](../../Sources/FlowMeter/HistoryStore.swift), [Archive.capture, record](../../linux/flowd/src/archive.rs) |
| Квоты | На обеих ОС файловые базы квот используют журнал отката SQLite (`journal_mode=DELETE`) и `synchronous=EXTRA`. Отдельные базы истории сохраняют `WAL`. [Budget.initialize](../../Backend/relay.py), [configure_writer, require_rollback_journal](../../crates/flow-history/src/budget.rs), [journal_mode](../../Sources/FlowMeter/HistoryStore.swift), [History.open](../../crates/flow-history/src/archive.rs) |
| Журналы Redirector | Адаптер отбрасывает стандартный вывод и поток ошибок запускаемого Redirector. Сам провайдер вызывает системный журнал с пометкой `.public` для пути сокета, выборки приложений, сведений о процессе и ряда ошибок, включая описание потока при сбое подготовки сообщения. [protected_source](../../Backend/native/prepare.py), [TransparentProxyProvider.startProxy, handleNewFlow](https://github.com/mitmproxy/mitmproxy_rs/blob/029c0b30bcd4d27875eeaa6c08f54dc1c919fc01/mitmproxy-macos/redirector/network-extension/TransparentProxyProvider.swift) |
| Rust ABI на Mac | Swift передаёт в Rust байты импортируемого документа правил либо правила и запрос предпросмотра (домен, путь приложения, IP, порт и транспорт). Указатели принадлежат вызывающей стороне. Контракт не передаёт ключ Связки ключей или дескриптор TUN. Библиотека работает в адресном пространстве Flow с его правами. [parse](../../Sources/FlowMeter/PortableRoutes.swift), [preview](../../Sources/FlowMeter/PortablePolicy.swift), [flow_routes_validate_v1, flow_policy_preview_v1](../../crates/flow-policy/src/ffi.rs) |
