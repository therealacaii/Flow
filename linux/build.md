# Как собрать и проверить Flow для Linux

[English](build.en.md)

Собирайте из корня проекта на Linux или в контейнерах. Нужны Docker с BuildKit, образы Debian Bookworm, Ubuntu 24.04 и доступ к репозиториям зависимостей при сборке. Команды установки и сетевые проверки ниже рассчитаны на одноразовые контейнеры тестовой машины.

## Нативная сборка

На ARM64 и x86_64 выполните один и тот же набор команд в свежем каталоге вывода. Контекст сборки ограничивает `linux/Dockerfile.dockerignore`. Dockerfile использует Rust 1.95 и Go 1.27.5, проверяет форматирование и Clippy, запускает тесты Rust, собирает службы, клиент и два движка.

```bash
docker build --target packages --output type=local,dest=build/linux/packages -f linux/Dockerfile .
docker build --target test -t flow-test -f linux/Dockerfile .
```

Для каждой архитектуры ожидаются четыре DEB и четыре RPM: `flow`, `flow-headless`, `flow-ui`, `flow-xray`. Скрипт проверяет архитектуру ELF, динамический загрузчик, версии символов glibc до 2.36, файлы и разрешения пакетов. Инвентарь CycloneDX включает хеши исполняемых файлов.

Для уже подготовленного Linux-окружения эквивалентная команда упаковки:

```bash
bash linux/build.sh "$(dpkg --print-architecture)" "$PWD/build/linux"
```

`linux/build.sh` принимает целевой `arm64` или `amd64`. При кросс-сборке требуются соответствующий Rust target, GCC, binutils, заголовки целевой системы и библиотеки GTK, libadwaita и systemd. SQLite входит в `flowd` через `libsqlite3-sys`. `FLOW_CROSS_PC` задаёт пути `pkg-config` для целевого ABI. Для повторной упаковки можно использовать `FLOW_PREBUILT_ENGINES`: в подкаталоге архитектуры должны лежать `sing-box`, `xray`, `engines.sha256` и `notices/` от проверенной сборки `linux/engines/build.sh`. Сверяйте происхождение исходного комплекта отдельно.

## Установка и локальная передача

Каждую проверку запускайте в новом контейнере с выключенной внешней сетью. Первая команда проверяет установленный DEB, пользовательский IPC, квоты, GTK и временный кошелёк. Вторая использует локальные серверы протоколов и собственный тестовый сертификат.

```bash
docker run --rm --network none --security-opt no-new-privileges -e FLOW_CANCEL_RUNS=100 flow-test
docker run --rm --network none --security-opt no-new-privileges flow-test bash integration/protocols.sh
```

В `linux/integration/package.sh` проверяются установка, отказ удаления при занятой службе, переустановка и сохранность тестовых данных. `linux/integration/components.sh` принимает пути к `flow-headless`, `flow-ui`, `flow-xray` в этом порядке. Проверка открывает TCP-соединение и удаляет UI до его завершения. Эти два сценария требуют контейнера с зависимостями, но без уже установленного Flow.

## Системный туннель

Только для изолированного Linux-стенда с доступным `/dev/net/tun`. До установки фильтра трафик может идти напрямую. У контейнера нет внешней сети, подключённых каталогов пользователя или доступа к шине основной ОС. Весь трафик принимает локальный тестовый сервер. Не подключайте к нему сетевое пространство хоста.

```bash
isolated=(--rm --network none --dns 127.0.0.53 --cap-add NET_ADMIN --device /dev/net/tun --security-opt no-new-privileges)
docker run "${isolated[@]}" flow-test timeout 180 sh tests/failures.sh
docker run "${isolated[@]}" flow-test timeout 150 python3 -B integration/tunnel.py --system --check-policy --race --link --pause
docker run "${isolated[@]}" flow-test timeout 150 python3 -B integration/tunnel.py --system --ipv6 --gateway --check-policy
docker run "${isolated[@]}" flow-test timeout 150 python3 -B integration/tunnel.py --system --helper-restart
docker run "${isolated[@]}" flow-test timeout 150 python3 -B integration/tunnel.py --system --firewall-event
docker run "${isolated[@]}" flow-test timeout 150 python3 -B integration/tunnel.py --system --vless-udp --check-policy --strict-request
```

Сверьте код завершения, сообщения `PASS` и `Timing:`, исходящее направление на независимом получателе и возврат сети в исходное состояние. Ключ `--strict-request` проверяет интервал от команды подключения до `offline`, включая запрос прав. Без него тест отдельно сообщает о прямых пакетах LLMNR, если после их получения стенд ещё подтвердил отсутствие фильтра. Этот строгий критерий тогда не выполнен, даже при успешной проверке периода действия фильтра. [CI](../.github/workflows/linux.yml) также проверяет отказ в правах, отмену, перезапуск, потерю фильтра и истечение подтверждения HTTPS.

Контейнер использует ядро хоста. Для решения о стабильной поддержке нужны отдельные прогоны на нативных машинах обеих архитектур с обычным входом пользователя, системной загрузкой, интерактивным polkit и штатной политикой безопасности.
