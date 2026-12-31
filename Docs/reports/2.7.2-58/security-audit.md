# Внутренний аудит Flow 2.7.2 (58)

Linux 0.1.0-2 · 2026-12-31T08:00:42+00:00

Только для изолированных испытаний. В Linux до установки фильтра трафик может идти напрямую. На Mac системный туннель требует отдельной проверки. Издатель пакетов не подтверждён.

Внутренний аудит и ИИ-ревью. Всего 28 замечаний. Исправлено 21 замечание, частично исправлены 3, открыты 2. Ещё 2 записи описывают ограничения. Шесть исправлений относятся к проверке отчёта. Внешнего аудита не было.

[HTML](index.html) · [JSON](test-results.json) · [SBOM](sbom.cdx.json) · [SHA-256](checksums.sha256)

В Linux код 0 вернули 130 из 132 команд основной серии. На Debian 13 ARM64 наблюдатель видел прямой LLMNR до установки фильтра в отдельной проверке и трёх повторах. Причины сбоев под QEMU требуют проверки на физических машинах.

Нужны физические Intel Mac и Linux обеих архитектур, штатная загрузка служб, сон, смена сети и проверка доступности на настоящем рабочем столе.

Нет подтверждения на действующем Redirector, проверки рабочих маршрутов Mac, запуска CodeQL в GitHub или независимого внешнего заключения.

## [FLOW-01](index.html#label-FLOW-01) · Отложенный запуск прокси после отмены

High · macOS · VPNModel · fixed

**Последствия.** Сохранение результата автоподбора могло завершиться после команды остановки и снова запустить прокси.

**Исправление.** Перед запуском Flow снова сверяет намерение пользователя, выбранный профиль и сеть. Отмена и новый выбор отзывают отложенное действие.

**Остаточный риск.** Опыты с локальным слушателем не проверяют восстановление системной сети после сна.

Проверка: `Sources/FlowMeter/VPNModel.swift`, `Tests/FlowMeterTests/VPNModelTests.swift: interruptAutomaticProxyWinnerWrite, automaticProxyUsesOnlyLatestRequest`

Записи: [`mac-arm64-debug`](index.html#label-test-mac-arm64-debug), [`mac-x86_64-release`](index.html#label-test-mac-x86_64-release), [`cancel-arm64`](index.html#label-test-cancel-arm64), [`cancel-x86_64`](index.html#label-test-cancel-x86_64)

## [FLOW-02](index.html#label-FLOW-02) · Подтверждение остановки и смены правил

High · macOS · TunnelEngine · fixed

**Последствия.** После потери управляющего канала приложение могло показать завершение сеанса или прежнюю политику без ответа владельца туннеля.

**Исправление.** После передачи профиля требуется конечный ответ. Для принятой смены правил Flow проверяет ревизию и исходный запуск. При неопределённости сохраняется возможность отключить туннель.

**Остаточный риск.** Проверены модель и локальные каналы. Смена реальных системных маршрутов и XPC с Developer ID требуют отдельного стенда.

Проверка: `Sources/FlowMeter/TunnelPolicyUpdate.swift`, `Sources/FlowMeter/TunnelEngine.swift`, `Tests/FlowMeterTests/TunnelEngineTests.swift: timedOutCommitRemainsUnconfirmedUntilExactOwnerRevision, ordinaryChannelLossCannotConfirmQuit`

Записи: [`mac-arm64-release`](index.html#label-test-mac-arm64-release), [`mac-x86_64-debug`](index.html#label-test-mac-x86_64-debug), [`mac-system`](index.html#label-test-mac-system)

## [FLOW-03](index.html#label-FLOW-03) · Возврат части израсходованной квоты после аварии

High · macOS + Linux · SQLite · fixed

**Последствия.** В опыте с утраченным журналом WAL база показывала 120 Б вместо ранее подтверждённых 190 Б. Повторно становились доступны 70 Б.

**Исправление.** Для квот обеих систем применены DELETE и synchronous=EXTRA. Миграция переносит старый WAL до первой выдачи байтов. Базы истории по-прежнему используют WAL.

**Остаточный риск.** Гарантии зависят от файловой системы и подтверждения записи накопителем. Тест аварии процесса не моделирует физическую поломку диска.

Проверка: `Backend/relay.py`, `Backend/test_budget_storage.py: test_committed_spend_survives_abrupt_exit_without_wal`, `crates/flow-history/src/budget/upgrade.rs: recovered_wal_is_folded_into_main_before_new_grants`

Записи: [`mac-arm64-backend`](index.html#label-test-mac-arm64-backend), [`mac-x86_64-backend`](index.html#label-test-mac-x86_64-backend), [`linux-arm64-unit`](index.html#label-test-linux-arm64-unit), [`linux-amd64-unit`](index.html#label-test-linux-amd64-unit)

## [FLOW-04](index.html#label-FLOW-04) · Утрата или подмена базы расхода

High · macOS + Linux · Quota · partial

**Последствия.** Повреждённую базу можно было принять за новую и потерять накопленный расход.

**Исправление.** Проверки каталога, блокировки, маркера и схемы останавливают выдачу при обнаруженном расхождении. На Linux сохраняются закрытые снимки прежних схем.

**Остаточный риск.** Восстановление согласованной старой копии может остаться незамеченным. Квота не служит средством финансового учёта или защиты от владельца хранилища.

Проверка: `Backend/test_budget_storage.py`, `crates/flow-history/src/budget/upgrade.rs`, `linux/integration/upgrade.py`, `linux/integration/roundtrip.py`

Записи: [`mac-arm64-upgrade`](index.html#label-test-mac-arm64-upgrade), [`mac-x86_64-upgrade`](index.html#label-test-mac-x86_64-upgrade), [`upgrade-arm64-noble-1`](index.html#label-test-upgrade-arm64-noble-1), [`upgrade-amd64-noble-1-emu`](index.html#label-test-upgrade-amd64-noble-1-emu)

## [FLOW-05](index.html#label-FLOW-05) · Устаревшее разрешение на передачу

High · Linux · flowd / sing-box · fixed

**Последствия.** Смена владельца сокета или поколения сеанса могла оставить приложению чужое решение о маршруте или квоте.

**Исправление.** Контроллер повторно проверяет владельца, сеанс и идентификатор запроса. При потере подтверждения новых разрешений нет. Управляемый TUN отклоняет неподтверждённое приложение.

**Остаточный риск.** Проверка владельца относится к моменту наблюдения. Доверенный посредник может действовать от имени других программ. Закрытие уже принятых соединений асинхронно.

Проверка: `linux/flowd/src/identity.rs`, `linux/flowd/src/relay/managed.rs`, `linux/engines/gate_linux.go`, `linux/integration/managed_tun.py`

Записи: [`ownership-arm64-noble-1`](index.html#label-test-ownership-arm64-noble-1), [`ownership-amd64-noble-1-emu`](index.html#label-test-ownership-amd64-noble-1-emu), [`tunnel-resolute-system-managed-handoff-foreign-other-dns-check-policy`](index.html#label-test-tunnel-resolute-system-managed-handoff-foreign-other-dns-check-policy), [`tunnel-resolute-system-amd64-emu-mark-qhelper-managed-handoff-foreign-other-dns-check-policy`](index.html#label-test-tunnel-resolute-system-amd64-emu-mark-qhelper-managed-handoff-foreign-other-dns-check-policy), [`association-arm64`](index.html#label-test-association-arm64), [`association-amd64`](index.html#label-test-association-amd64), [`fd-share-arm64`](index.html#label-test-fd-share-arm64), [`fd-share-amd64`](index.html#label-test-fd-share-amd64), [`quota-wait-arm64`](index.html#label-test-quota-wait-arm64), [`quota-wait-amd64`](index.html#label-test-quota-wait-amd64), [`group-udp-arm64`](index.html#label-test-group-udp-arm64), [`group-udp-amd64`](index.html#label-test-group-udp-amd64)

## [FLOW-06](index.html#label-FLOW-06) · Прямой трафик до установки фильтра

High · Linux · TUN / nftables · open

**Последствия.** В изолированной сети наблюдатель видел LLMNR после команды подключения. Следующая проверка ещё показывала отсутствие фильтра. Требование блокировки с момента команды не выполнено.

**Исправление.** В окне подтверждения, статусе и CLI есть предупреждение. Стенд различает период запроса прав, установленный фильтр и подтверждённую доступность HTTPS.

**Остаточный риск.** Системный режим нельзя считать непрерывной защитой с нажатия кнопки. Если такое свойство обязательно, не используйте его. Требуется отдельное решение для защиты до запуска сеанса.

Проверка: `linux/flow-netd/netd.c: method, authorize`, `linux/flow-netd/network.h: preflight, guard_install`, `linux/integration/filter_trace.py`, `linux/integration/tunnel.py: --strict-request`

Записи: [`earlier-llmnr`](index.html#label-test-earlier-llmnr), [`tunnel-resolute-cancel`](index.html#label-test-tunnel-resolute-cancel), [`tunnel-resolute-cancel-amd64-emu-mark-qhelper`](index.html#label-test-tunnel-resolute-cancel-amd64-emu-mark-qhelper), [`strict-linux`](index.html#label-test-strict-linux), [`earlier-05-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#label-test-earlier-05-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy), [`tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#label-test-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy), [`watch-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#label-test-watch-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy), [`repeat-07-r1-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#label-test-repeat-07-r1-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy), [`repeat-07-r2-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#label-test-repeat-07-r2-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy), [`repeat-07-r3-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#label-test-repeat-07-r3-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy)

## [FLOW-07](index.html#label-FLOW-07) · Показ устаревшего состояния фильтра

High · Linux · WatchGuard · fixed

**Последствия.** В прежнем кандидате при внешней потере фильтра статус менялся только при повторной сверке. На стенде это заняло 5,02 с в сеансе и 2,99 с при удержании.

**Исправление.** Системный помощник отслеживает nftables. Клиенту доступен только канал чтения. Закрытие канала отзывает доказательство и уведомляет подписчиков, в том числе при перезапуске движка.

**Остаточный риск.** Обнаружение асинхронно и не восстанавливает удалённый фильтр. Длительные изменения сторонних таблиц могут прервать сеанс. Время доставки IPC не измеряет перерисовку окна.

Проверка: `linux/flow-netd/watch.h`, `linux/flowd/src/net.rs`, `linux/flowd/src/engine.rs`, `linux/flowd/src/daemon.rs`, `linux/integration/filter_trace.py: withdraw`

Записи: [`earlier-guard`](index.html#label-test-earlier-guard), [`tunnel-resolute-system-lost-active`](index.html#label-test-tunnel-resolute-system-lost-active), [`tunnel-resolute-system-lost-before`](index.html#label-test-tunnel-resolute-system-lost-before), [`tunnel-resolute-system-lost-retry`](index.html#label-test-tunnel-resolute-system-lost-retry), [`tunnel-resolute-system-lost-retry-amd64-emu-mark-qhelper`](index.html#label-test-tunnel-resolute-system-lost-retry-amd64-emu-mark-qhelper), [`tunnel-resolute-system-lost`](index.html#label-test-tunnel-resolute-system-lost)

## [FLOW-08](index.html#label-FLOW-08) · Обработка явно запрещённого DNS

Medium · Linux · DNS · fixed

**Последствия.** В управляемом режиме запрос к запрещённому адресу мог получить ответ от служебного резолвера.

**Исправление.** Служебное назначение выделено отдельно. Другие назначения порта 53 блокируются. Конфликтующие правила отклоняются до переключения сети.

**Остаточный риск.** Служебный DNS общий и исключён из индивидуального бюджета. Встроенный в приложение DoH может выглядеть как обычный HTTPS.

Проверка: `linux/flowd/src/net.rs`, `linux/flowd/src/engine.rs`, `linux/integration/managed_tun.py: setup, check`

Записи: [`tunnel-resolute-system-managed-handoff-foreign-other-dns-check-policy`](index.html#label-test-tunnel-resolute-system-managed-handoff-foreign-other-dns-check-policy), [`tunnel-resolute-system-amd64-emu-mark-qhelper-managed-handoff-foreign-other-dns-check-policy`](index.html#label-test-tunnel-resolute-system-amd64-emu-mark-qhelper-managed-handoff-foreign-other-dns-check-policy)

## [FLOW-09](index.html#label-FLOW-09) · Правки временного списка затрагивали сохранённые правила

High · Linux · Secret Service · fixed

**Последствия.** После временного импорта могли потеряться назначения серверов из сохранённого списка.

**Исправление.** Временный каталог и политика отделены. Разблокировка восстанавливает сохранённые привязки. Интерфейс предупреждает о сроке правок.

**Остаточный риск.** Проверен локальный сеанс Secret Service. Поведение штатных кошельков после сна и повторного входа требует проверки на рабочих столах.

Проверка: `linux/flowd/src/daemon.rs: temporary_policy`, `linux/flowd/src/store.rs`, `linux/integration/wallet.py`

Записи: [`linux-arm64-desktop`](index.html#label-test-linux-arm64-desktop), [`linux-amd64-desktop`](index.html#label-test-linux-amd64-desktop)

## [FLOW-10](index.html#label-FLOW-10) · Одна ссылка подписки вызывала несколько запросов

Medium · Linux · HTTPS / curl · fixed

**Последствия.** Клиент мог раскрыть часть URL по правилам подстановки curl и запросить другие адреса у провайдера.

**Исправление.** Подстановка отключена. Стенд проверяет буквальные скобки и отказы при переходах, ошибках и превышении размера.

**Остаточный риск.** Провайдер видит запрос и может менять содержимое подписки. При импорте Flow не подтверждает благонадёжность сервера.

Проверка: `linux/flowd/src/store.rs`, `linux/integration/subscription.py`

Записи: [`protocols-arm64-noble-1`](index.html#label-test-protocols-arm64-noble-1), [`protocols-amd64-noble-1-emu`](index.html#label-test-protocols-amd64-noble-1-emu)

## [FLOW-11](index.html#label-FLOW-11) · Чувствительные данные в отображаемых строках

Medium · macOS + Linux · Import · fixed

**Последствия.** Кодирование и длинные названия могли скрывать признаки ссылки в подписи сервера или ошибке.

**Исправление.** Ограничены размер и глубина обработки, ошибки используют фиксированные сообщения. Неоднозначные настройки Xray отклоняются.

**Остаточный риск.** Произвольное имя может само содержать личные сведения. Перед передачей отчёта, снимка или вывода CLI нужна ручная проверка.

Проверка: `Tests/FlowMeterTests/VPNImportTests.swift`, `Tests/FlowMeterTests/XrayBridgeTests.swift`, `crates/flow-formats/src/lib.rs`, `linux/integration/catalog.py`

Записи: [`mac-arm64-debug`](index.html#label-test-mac-arm64-debug), [`linux-arm64-unit`](index.html#label-test-linux-arm64-unit), [`catalog-arm64-noble-1`](index.html#label-test-catalog-arm64-noble-1), [`catalog-amd64-noble-1-emu`](index.html#label-test-catalog-amd64-noble-1-emu)

## [FLOW-12](index.html#label-FLOW-12) · Пропуски в истории и устаревшие данные

Medium · macOS + Linux · History · fixed

**Последствия.** Потерянный отсчёт мог выглядеть как простой. Переполнение очереди или выход могли оставить неполную историю. Выключенный сбор задерживал очистку старых строк.

**Исправление.** Появились отдельные признаки пропуска, обслуживание архива и проверка завершения записи. Для Linux предусмотрено время на запись до ожидания сетевых процессов.

**Остаточный риск.** Зависший диск может помешать даже записи признака пропуска. Метрики приложения и интерфейса относятся к разным слоям.

Проверка: `Sources/FlowMeter/HistoryModel.swift`, `Tests/FlowMeterTests/HistoryTests.swift`, `linux/flowd/src/archive/shutdown_tests.rs`, `linux/integration/history.py`

Записи: [`mac-arm64-release`](index.html#label-test-mac-arm64-release), [`linux-arm64-unit`](index.html#label-test-linux-arm64-unit), [`history-arm64-noble-1`](index.html#label-test-history-arm64-noble-1), [`history-amd64-noble-1-emu`](index.html#label-test-history-amd64-noble-1-emu), [`retention-arm64`](index.html#label-test-retention-arm64), [`retention-amd64`](index.html#label-test-retention-amd64), [`interrupted-27-amd64-database`](index.html#label-test-interrupted-27-amd64-database)

## [FLOW-13](index.html#label-FLOW-13) · Подтверждение управления локальным перехватом

High · macOS · Redirector · partial

**Последствия.** Очередь могла принять команду при уже потерянной связи с провайдером. Приложение могло считать остановку выполненной раньше времени.

**Исправление.** Адаптер проверяет собеседника и размер сообщений, ограничивает очередь и различает запись в сокет, ошибку и выход процесса. Flow запрашивает подтверждение выхода и при одних активных лимитах.

**Остаточный риск.** Протокол расширения не подтверждает фактическое применение списка. Работа с запущенным системным расширением и одобрением пользователя здесь не проверялась.

Проверка: `Backend/native/capture/src/peer.rs`, `Backend/native/capture/src/submission.rs`, `Backend/test_shutdown.py`, `Tests/FlowMeterTests/ApplicationTerminationTests.swift`

Записи: [`mac-arm64-adapter`](index.html#label-test-mac-arm64-adapter), [`mac-x86_64-adapter`](index.html#label-test-mac-x86_64-adapter), [`mac-arm64-backend`](index.html#label-test-mac-arm64-backend), [`mac-system`](index.html#label-test-mac-system)

## [FLOW-14](index.html#label-FLOW-14) · Совпадения с бюллетенями в прежней поставке

High · Go · Rust · Python · fixed

**Последствия.** Сканеры отметили символы в старых движках и версии вложенных зависимостей wheel. Проверки списка пакетов Python было недостаточно.

**Исправление.** Оба движка собраны из закреплённых исходников, обновлены зависимости Rust. Локальный адаптер заменил полный wheel. Контрольные суммы движков сверены с инвентарями.

**Остаточный риск.** Совпадение не доказывает достижимость. Отсутствие совпадений ограничено версиями баз. Состав подписанного провайдера раскрыт не полностью.

Проверка: `linux/engines/pins/sources.sh`, `Backend/native/prepare.py`, `Scripts/security/scan-go.py`, `Scripts/security/inventory.py`

Записи: [`scan-go`](index.html#label-test-scan-go), [`scan-rust`](index.html#label-test-scan-rust), [`scan-python`](index.html#label-test-scan-python), [`scan-swift`](index.html#label-test-scan-swift), [`inventory`](index.html#label-test-inventory)

## [FLOW-15](index.html#label-FLOW-15) · Локальные пути и повторное использование результатов сборки

Medium · macOS + Linux · Packaging · fixed

**Последствия.** Отладочная информация могла раскрывать каталог сборки. Повторная упаковка Mac могла затронуть существующий комплект.

**Исправление.** Перед подписью удаляется отладочная информация. Скрипты Mac требуют свежие пути. Проверяются корень DMG, файлы приложения, заголовки и распакованные пакеты Linux. В локальный ZIP попадают только файлы из проверенного списка с совпадающими хешами.

**Остаточный риск.** Поиск шаблонов не разбирает все форматы вложенных архивов. Сборка и публикация требуют независимого просмотра.

Проверка: `Scripts/build-app.sh`, `Scripts/package-release.sh`, `Scripts/qa/verify-dmg.sh`, `Scripts/security/inventory.py`, `crates/release-env.sh`

Записи: [`mac-arm64-verify`](index.html#label-test-mac-arm64-verify), [`mac-x86_64-verify`](index.html#label-test-mac-x86_64-verify), [`inventory`](index.html#label-test-inventory)

## [FLOW-16](index.html#label-FLOW-16) · Не подтверждён издатель локальных пакетов

High · Distribution · open

**Последствия.** Получатель не может установить личность издателя по контрольной сумме из того же каталога.

**Исправление.** Сверены байты и локальные подписи. Выпуск требует подтверждённого источника, подписанных ведомостей, проверки чистой установки и отдельного решения владельца.

**Остаточный риск.** DMG содержат приложения с подписью ad hoc, без нотариализации. DEB и RPM не подписаны. Отчёт не даёт разрешения на распространение.

Проверка: `Scripts/qa/verify-dmg.sh`, `Packaging/linux/package.py`, `Docs/quality/RELEASE-CHECKLIST.md`

Записи: [`mac-arm64-verify`](index.html#label-test-mac-arm64-verify), [`mac-x86_64-verify`](index.html#label-test-mac-x86_64-verify), [`inventory`](index.html#label-test-inventory), [`release-signing`](index.html#label-test-release-signing)

## [FLOW-17](index.html#label-FLOW-17) · Системные журналы стороннего расширения

Medium · macOS · Privacy · documented

**Последствия.** Диагностика поставщика может включать путь сокета, идентификаторы программ и данные об ошибках соединений.

**Исправление.** В политике описаны границы журналирования. Проверка не меняет уже подписанное расширение.

**Остаточный риск.** Срок и доступность записей зависят от ОС. Утверждение о полном отсутствии журналов не обосновано.

Проверка: `PRIVACY.md`, `Docs/security/SECURITY-ARCHITECTURE.md`, `Backend/native/prepare.py`

Записи: [`privacy-review`](index.html#label-test-privacy-review), [`mac-system`](index.html#label-test-mac-system)

## [FLOW-18](index.html#label-FLOW-18) · Срок ограничений и выбор образа для Intel

Low · macOS · Updates / rules · fixed

**Последствия.** Можно было сохранить истёкший срок. Неподходящий образ обновления мог не запуститься на Intel.

**Исправление.** Для истёкшего правила требуется явное продление. Срок после включения фиксируется один раз. Intel выбирает только загруженный образ x86_64.

**Остаточный риск.** Тесты под Rosetta не подтверждают запуск на физическом Intel Mac.

Проверка: `Sources/FlowMeter/FlowUpdates.swift`, `Tests/FlowMeterTests/FlowUpdateTests.swift`, `Tests/FlowMeterTests/RulesTests.swift`

Записи: [`mac-arm64-debug`](index.html#label-test-mac-arm64-debug), [`mac-x86_64-debug`](index.html#label-test-mac-x86_64-debug)

## [FLOW-19](index.html#label-FLOW-19) · Границы эмуляции и часовых шкал

Informational · Lab · macOS / Linux · documented

**Последствия.** Время процессора под Rosetta можно существенно занизить при использовании виртуальной шкалы времени. Встроенная трансляция Linux не поддержала часть системных вызовов.

**Исправление.** Для замеров CPU используется проверка по процессорным часам. В отчёте указаны эмуляторы, контрольные отказы и особенности сетевого стенда.

**Остаточный риск.** В трёх сериях с Python через binfmt прервался дочерний клиент. При явном запуске через QEMU 10.2.1 прошли 300 передач. Причины сбоев под эмуляцией и одиночного отказа при запуске IPv6 остаются неизвестными. Нужен повтор на физических устройствах.

Проверка: `Scripts/qa/measure-relay.py: cpu_clock`, `Scripts/qa/qemu-10.2.1-linux-user.patch`, `linux/integration/roundtrip.sh`, `linux/integration/ownership.py: ClientExit, monitor_transfers`, `linux/integration/client_control.py: take_over`, `linux/integration/handoff-driver.sh: sys.executable`

Записи: [`earlier-rollback`](index.html#label-test-earlier-rollback), [`earlier-gateway`](index.html#label-test-earlier-gateway), [`roundtrip-noble-amd64`](index.html#label-test-roundtrip-noble-amd64), [`components-resolute-amd64`](index.html#label-test-components-resolute-amd64), [`proxy-amd64-noble-100-emu`](index.html#label-test-proxy-amd64-noble-100-emu), [`proxy-amd64-native-driver-3`](index.html#label-test-proxy-amd64-native-driver-3), [`physical-devices`](index.html#label-test-physical-devices), [`earlier-04-components-resolute-amd64`](index.html#label-test-earlier-04-components-resolute-amd64), [`earlier-04-proxy-amd64-noble-100-emu`](index.html#label-test-earlier-04-proxy-amd64-noble-100-emu), [`earlier-05-history-amd64-noble-1-emu`](index.html#label-test-earlier-05-history-amd64-noble-1-emu), [`earlier-05-matrix-resolute-amd64`](index.html#label-test-earlier-05-matrix-resolute-amd64), [`matrix-noble-amd64`](index.html#label-test-matrix-noble-amd64), [`repeat-06-r1-matrix-noble-amd64`](index.html#label-test-repeat-06-r1-matrix-noble-amd64), [`repeat-06-explicit-1-matrix-noble-amd64`](index.html#label-test-repeat-06-explicit-1-matrix-noble-amd64), [`repeat-06-native-1`](index.html#label-test-repeat-06-native-1), [`earlier-06-matrix-noble-amd64`](index.html#label-test-earlier-06-matrix-noble-amd64), [`repeat-07-r1-matrix-noble-amd64`](index.html#label-test-repeat-07-r1-matrix-noble-amd64), [`repeat-07-native-1`](index.html#label-test-repeat-07-native-1), [`matrix-trixie-amd64`](index.html#label-test-matrix-trixie-amd64), [`repeat-07-r1-matrix-trixie-amd64`](index.html#label-test-repeat-07-r1-matrix-trixie-amd64), [`repeat-07-check1-matrix-trixie-amd64`](index.html#label-test-repeat-07-check1-matrix-trixie-amd64), [`desktop`](index.html#label-test-desktop), [`atspi-tree`](index.html#label-test-atspi-tree), [`repeat-07-check1-desktop`](index.html#label-test-repeat-07-check1-desktop), [`tcp-client-binfmt-1`](index.html#label-test-tcp-client-binfmt-1), [`tcp-client-control-binfmt-1`](index.html#label-test-tcp-client-control-binfmt-1), [`tcp-client-explicit-1`](index.html#label-test-tcp-client-explicit-1), [`tcp-client-control-explicit-1`](index.html#label-test-tcp-client-control-explicit-1), [`tcp-client-baseline-binfmt-3`](index.html#label-test-tcp-client-baseline-binfmt-3), [`tcp-client-temphome-binfmt-1`](index.html#label-test-tcp-client-temphome-binfmt-1)

## [FLOW-20](index.html#label-FLOW-20) · Ложный отказ при открытии соединения с движком

Medium · Linux · flowd / TCP · fixed

**Последствия.** Когда ядро ОС ещё не подтвердило владельца нового сокета, исправный локальный прокси мог вернуть отказ SOCKS5 до передачи данных.

**Исправление.** При первом обращении к дочернему процессу разрешено одно уточнение владельца того же сокета. Затем обязательны проверка дескриптора и повторная сверка владельца. При любом расхождении авторизация не начинается.

**Остаточный риск.** На стенде проверены короткие соединения, включая отказ при подмене идентичности. Нужен повтор на физических системах и с другими версиями ядра ОС.

Проверка: `linux/flowd/src/identity.rs: diag::checked, verify_child_accept`, `linux/flowd/src/relay.rs: unverified_listener_receives_no_greeting_or_credentials`, `linux/integration/peer_check.py`

Записи: [`early-connect-refusal`](index.html#label-test-early-connect-refusal), [`peer-stock-short-a`](index.html#label-test-peer-stock-short-a), [`peer-readback-short-a`](index.html#label-test-peer-readback-short-a), [`peer-unit-arm64`](index.html#label-test-peer-unit-arm64), [`peer-unit-amd64`](index.html#label-test-peer-unit-amd64), [`peer-check-arm64`](index.html#label-test-peer-check-arm64), [`peer-check-amd64`](index.html#label-test-peer-check-amd64), [`attempt-17-arm64-old-stream`](index.html#label-test-attempt-17-arm64-old-stream), [`bench-arm64-old-stream`](index.html#label-test-bench-arm64-old-stream), [`bench-arm64-stream`](index.html#label-test-bench-arm64-stream)

## [FLOW-21](index.html#label-FLOW-21) · Запоздалый счётчик пересекал границу согласия

High · Linux · flowd / history · fixed

**Последствия.** Обновление после включения архива могло записать путь программы и объёмы более ранней передачи. При паузе и возобновлении счётчик мог отнести их к новому периоду.

**Исправление.** Служба сверяет состояние мониторинга и разрешение на запись перед передачей и при публикации счётчика. Активность и архив имеют отдельные суммы. При ошибке синхронизации после замены настроек сбор останавливается до перезапуска.

**Остаточный риск.** На границе переключения передача может остаться вне архива. При ошибке синхронизации следующий запуск читает файл с диска. Нужно проверить оба переключателя. Существующие данные удаляются по сроку хранения.

Проверка: `linux/flowd/src/relay.rs: configure, account_at`, `linux/flowd/src/relay/datagram.rs: account`, `linux/flowd/src/daemon.rs: apply_settings`, `linux/integration/history.py`

Записи: [`earlier-05-matrix-noble-arm64`](index.html#label-test-earlier-05-matrix-noble-arm64), [`history-before-consent`](index.html#label-test-history-before-consent), [`history-after-consent`](index.html#label-test-history-after-consent), [`history-fsync`](index.html#label-test-history-fsync), [`history-unit-arm64`](index.html#label-test-history-unit-arm64), [`history-unit-amd64`](index.html#label-test-history-unit-amd64), [`history-arm64-noble-1`](index.html#label-test-history-arm64-noble-1), [`history-amd64-noble-1-emu`](index.html#label-test-history-amd64-noble-1-emu), [`history-before-immediate`](index.html#label-test-history-before-immediate), [`history-series-arm64`](index.html#label-test-history-series-arm64), [`history-series-amd64`](index.html#label-test-history-series-amd64)

## [FLOW-22](index.html#label-FLOW-22) · Прерывание UDP при выходе соседнего процесса

Medium · Linux · flowd / UDP · partial

**Последствия.** При завершении другой программы того же пользователя служба могла потерять доступ к её дескрипторам до появления отметки о выходе. Проверка останавливала передачу. В одном опыте закрылась одна из восьми ассоциаций.

**Исправление.** Служба уточняет состояние процесса в пределах исходного срока. Для пропуска требуется подтверждение завершения. Параллельные проверки могут читать список процессов вместе. Для следующего сокета и после ожидания списания нужен новый обход.

**Остаточный риск.** При недоступных сведениях остаётся отказ. В одном из опытов с промежуточной сборкой закрытие повторилось. Причина этого случая неизвестна. Обход видимых процессов отражает владение в момент наблюдения.

Проверка: `linux/flowd/src/identity.rs: departed, confirm_exit, pid_gone`, `linux/flowd/src/identity/association.rs: UdpLookups, confirm_with_budget`, `linux/flowd/src/identity/association/tests.rs: delayed_follower_rescans_new_holder_with_the_original_budget`, `linux/integration/association_load.py`, `linux/integration/association_quota.py`

Записи: [`earlier-06-fd-load-arm64`](index.html#label-test-earlier-06-fd-load-arm64), [`earlier-06-fd-load-amd64`](index.html#label-test-earlier-06-fd-load-amd64), [`early-udp-queue`](index.html#label-test-early-udp-queue), [`pilot-load-a-arm64`](index.html#label-test-pilot-load-a-arm64), [`pilot-load-b-arm64`](index.html#label-test-pilot-load-b-arm64), [`queue-unit-arm64`](index.html#label-test-queue-unit-arm64), [`queue-unit-amd64`](index.html#label-test-queue-unit-amd64), [`fd-load-arm64`](index.html#label-test-fd-load-arm64), [`fd-load-amd64`](index.html#label-test-fd-load-amd64), [`fd-share-arm64`](index.html#label-test-fd-share-arm64), [`fd-share-amd64`](index.html#label-test-fd-share-amd64), [`quota-wait-arm64`](index.html#label-test-quota-wait-arm64), [`quota-wait-amd64`](index.html#label-test-quota-wait-amd64), [`ci-debit-setup`](index.html#label-test-ci-debit-setup), [`ci-debit-test`](index.html#label-test-ci-debit-test), [`bench-udp-delivery-arm64`](index.html#label-test-bench-udp-delivery-arm64), [`bench-udp-delivery-amd64`](index.html#label-test-bench-udp-delivery-amd64)

## [FLOW-23](index.html#label-FLOW-23) · Пропуск обязательной проверки выхода

High · Reports · TAP · fixed

**Последствия.** Запись с кодом 0 и подтверждённым восстановлением могла пройти без обязательных контрольных пакетов TAP.

**Исправление.** Проверяющий код различает сценарии с наблюдателем, отзывом статуса и отказом в правах. Для каждого нужны соответствующие наблюдения.

**Остаточный риск.** Проверка полноты не расширяет охват самого наблюдателя и не устраняет риск FLOW-06.

Проверка: `Scripts/reports/network.py: observation, NO_TAP`, `linux/integration/tunnel.py: FilterTrace`, `Scripts/reports/test_runner.py: test_tap_fixture_cannot_pass_on_restoration_alone`

Записи: [`report-tap`](index.html#label-test-report-tap), [`watch-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#label-test-watch-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy)

## [FLOW-24](index.html#label-FLOW-24) · Неверный статус прежнего измерения

High · Reports · archive · fixed

**Последствия.** В сводке можно было пометить неудачный опыт UDP успешным, хотя исходная запись по-прежнему показывала отказ.

**Исправление.** Сценарии сверяются с отдельным архивом программ. Проверка заново вычисляет исход UDP и требует сохранить прежние отказы и повторы.

**Остаточный риск.** Проверка внутренней согласованности не подтверждает происхождение исходного архива. Для этого нужны доверенные подписи.

Проверка: `Scripts/reports/network.py: archived, archived_udp_result`, `Scripts/reports/controls.py: association_load`, `Scripts/reports/test_runner.py: test_archived_failure_cannot_disappear_or_borrow_current_programs`

Записи: [`report-archive`](index.html#label-test-report-archive), [`earlier-06-fd-load-arm64`](index.html#label-test-earlier-06-fd-load-arm64), [`earlier-06-bench-udp-tail-amd64`](index.html#label-test-earlier-06-bench-udp-tail-amd64)

## [FLOW-25](index.html#label-FLOW-25) · Повтор мог ссылаться на другую сборку

Medium · Reports · repeats · fixed

**Последствия.** При совпадении аргументов и архитектуры повтор можно было ошибочно связать с результатом прежней сборки.

**Исправление.** Для повторов основной серии дополнительно сверяются исходная серия, её протокол, код и условия выполнения.

**Остаточный риск.** Контроль с другим генератором остаётся отдельным опытом.

Проверка: `Scripts/reports/network.py: repeats`, `Scripts/reports/generate.py: validate`, `Scripts/reports/test_runner.py: test_repeat_cannot_point_to_an_identical_scenario_from_another_build`

Записи: [`report-repeat`](index.html#label-test-report-repeat), [`earlier-06-matrix-noble-amd64`](index.html#label-test-earlier-06-matrix-noble-amd64), [`repeat-07-r1-matrix-noble-amd64`](index.html#label-test-repeat-07-r1-matrix-noble-amd64)

## [FLOW-26](index.html#label-FLOW-26) · Статус Verified без проверки на устройстве

Medium · Reports · compatibility · fixed

**Последствия.** Статус мог опираться только на флаги строки совместимости при ссылке на эмулируемый запуск.

**Исправление.** Для каждой ссылки на подтверждённую проверку теперь обязательны физический стенд, успешный исход, совпадение ОС и архитектуры.

**Остаточный риск.** Проверка одного образа не подтверждает системный туннель, сон или остальные версии ОС.

Проверка: `Scripts/reports/generate.py: device_record`, `Scripts/reports/test_reports.py: test_verified_status_needs_a_successful_physical_observation`

Записи: [`report-device`](index.html#label-test-report-device), [`mac-arm64-verify`](index.html#label-test-mac-arm64-verify), [`physical-devices`](index.html#label-test-physical-devices)

## [FLOW-27](index.html#label-FLOW-27) · Поля с учётными данными в JSON

Medium · Reports · JSON · fixed

**Последствия.** Проверка шаблонов могла принять отдельное поле пароля или заголовок авторизации. Воспроизведено на вымышленных значениях.

**Исправление.** Проверка отклоняет известные имена таких полей после декодирования, в том числе во вложенных объектах.

**Остаточный риск.** Произвольное имя поля и незнакомый формат могут пройти. Перед публикацией нужен ручной просмотр.

Проверка: `Scripts/reports/generate.py: checked_json, PRIVATE_FIELDS`, `Scripts/reports/test_reports.py: test_no_unsafe_text_or_script_interpolation`

Записи: [`report-privacy`](index.html#label-test-report-privacy), [`actions-local`](index.html#label-test-actions-local), [`privacy-review`](index.html#label-test-privacy-review)

## [FLOW-28](index.html#label-FLOW-28) · Расхождение итогов и счётчиков процессов

Medium · Reports · CPU / memory · fixed

**Последствия.** Измеритель мог передать итоговую нагрузку CPU или память, расходящиеся со счётчиками процессов. Пересчёт сводки принимал эти значения. Ошибка воспроизведена на изменённых копиях записей.

**Исправление.** Пересчёт проверяет CPU Swift, суммы ресурсов ретранслятора Mac, такты и память процессов в простое Linux, затраты CPU и PSS при передаче UDP.

**Остаточный риск.** Согласованность полей не подтверждает происхождение записи. Для TCP без отдельных счётчиков процессов нельзя независимо восстановить затраты CPU по одному итоговому полю.

Проверка: `Scripts/reports/metrics.py: swift_cpu, relay_resources, idle_resources, udp_resources, stream_ticks`, `Scripts/reports/test_runner.py: test_resource_totals_need_matching_process_counters`, `Scripts/reports/test_resources.py: ResourceTests, reduce_fixture`

Записи: [`report-resources`](index.html#label-test-report-resources), [`bench-mac-arm64`](index.html#label-test-bench-mac-arm64), [`bench-mac-relay-arm64`](index.html#label-test-bench-mac-relay-arm64), [`bench-mac-relay-x86_64`](index.html#label-test-bench-mac-relay-x86_64), [`bench-arm64-idle`](index.html#label-test-bench-arm64-idle), [`bench-amd64-idle`](index.html#label-test-bench-amd64-idle), [`bench-arm64-udp-perf`](index.html#label-test-bench-arm64-udp-perf), [`bench-amd64-udp-perf`](index.html#label-test-bench-amd64-udp-perf)
