# Зависимости Flow

[English](DEPENDENCIES.en.md) · [Архитектура защиты](SECURITY-ARCHITECTURE.md)

Для [выпуска v2.7.2](https://github.com/therealacaii/Flow/releases/tag/v2.7.2) используйте [перечень компонентов (SBOM)](https://github.com/therealacaii/Flow/releases/download/v2.7.2/sbom.cdx.json) и [контрольные суммы установщиков](https://github.com/therealacaii/Flow/releases/download/v2.7.2/checksums.sha256). В выпуск входят Flow 2.7.2 (59) для macOS и экспериментальные пакеты Linux 0.1.0-2 только для изолированных испытаний. Перечни по системам и архитектурам находятся в `2.7.2-59/inventories/` в [архиве отчёта Actions](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-report-2.7.2-59.zip).

## Инвентари локального кандидата 2.7.2 (58)

Таблица и [сводный SBOM](../reports/2.7.2-58/sbom.cdx.json) относятся к локальному комплекту macOS 2.7.2 (58) и Linux 0.1.0-2. Для сверки конкретного файла выберите его систему и архитектуру.

| Сборка | CycloneDX 1.5 | Записей в `components` | `pkg:cargo` | `pkg:golang` |
|---|---|---:|---:|---:|
| macOS arm64 | [mac-arm64](../reports/2.7.2-58/inventories/mac-arm64.cdx.json) | 178 | 53 | 110 |
| macOS x86_64 | [mac-x86_64](../reports/2.7.2-58/inventories/mac-x86_64.cdx.json) | 178 | 53 | 110 |
| Linux arm64 | [linux-arm64](../reports/2.7.2-58/inventories/linux-arm64.cdx.json) | 263 | 140 | 108 |
| Linux amd64 | [linux-amd64](../reports/2.7.2-58/inventories/linux-amd64.cdx.json) | 263 | 140 | 108 |

В последние два столбца попали записи с соответствующим идентификатором пакета (`purl`). Остальные 15 записей в каждом файле включают программы, локальные библиотеки и другие компоненты. В четырёх перечнях нет графа `dependencies`. Для поиска цепочки зависимостей используйте манифесты и файлы фиксации версий.

## VPN-движки на обеих системах

Flow запускает sing-box и Xray отдельными процессами. [Общие параметры сборки](../../linux/engines/pins/sources.sh) задают Go 1.27.5, теги сборки, версии, ревизии и SHA-256 исходных архивов GitHub. Скрипты проверяют архивы тегов и подставляют проектные `go.mod` и `go.sum` из каталога каждого движка. Они собирают код с `-mod=readonly` и вызывают `go mod verify`.

| Исходники | Лицензия движка | Прямые и косвенные модули |
|---|---|---|
| SagerNet/sing-box 1.14.12, `68c269c0f816` | GPL-3.0-or-later | [sing-box/go.mod](../../linux/engines/pins/sing-box/go.mod), включая `golang.org/x/crypto` v0.62.0 |
| XTLS/Xray-core 26.12.22, `cb0b20ee851d` | MPL-2.0 | [xray/go.mod](../../linux/engines/pins/xray/go.mod), включая `golang.org/x/crypto` v0.61.0 |

Версии одного модуля могут различаться между движками. Фактический набор модулей каждого файла показывает `go version -m`. Стандартная библиотека Go указана отдельно (BSD-3-Clause).

- [macOS](../../Scripts/prepare-vpn-engine.sh): патчи `Scripts/sing-box-*.patch` и дополнительные файлы Go меняют определение владельца соединения, наблюдение за трафиком, группы, защиту TUN, обработку отказов, FakeIP и локальных маршрутов. Сборка подменяет `sing-tun` версии `v0.9.7-0.20261226025414-09853d2cb194` локальной копией с патчами `sing-tun-darwin-uplink` и `sing-tun-flow-tun-guard`. Дополнительные теги включают WireGuard, OpenVPN и OpenConnect.
- [Linux](../../linux/engines/build.sh): к sing-box применяются `sing-box-inherited-tun.patch` и `sing-box-managed-tun.patch`, добавляются `flow_linux.go` и `gate_linux.go`. Подмены `sing-tun` нет. На обеих платформах скрипты собирают Xray с выбранными модулями без отдельных патчей исходного кода Xray.

## macOS

| Компонент | Происхождение и границы |
|---|---|
| FlowMeter, FlowVPNHost, FlowVPNService | [Package.swift](../../Package.swift) и [упаковка](../../Scripts/build-app.sh). Приложение и сервис используют FlowVPNIPC. Статическую библиотеку `flow-policy` 0.1.0 получает только приложение. Её прямые зависимости: `serde` 1.0.230 и `serde_json` 1.0.157 из [Cargo.lock](../../Cargo.lock). |
| YAML | Единственная внешняя зависимость SwiftPM: jpsim/Yams 6.2.2, ревизия `a27b21e0c81c` в [Package.resolved](../../Package.resolved). Внутри Yams есть CYaml (libyaml). Обе лицензии MIT. [Проверка Swift](../../Scripts/security/check-swift.py) отдельно сверяет деревья `Sources` и `Sources/CYaml` при передаче `--checkout`. |
| Python | [Подготовка среды](../../Backend/prepare-runtime.sh) проверяет SHA-256 архива Astral `python-build-standalone` 3.12.16+20261208 для каждой архитектуры. В поставке CPython 3.12.16 (Python-2.0). [requirements.lock](../../Backend/requirements.lock) фиксирует единственный wheel `mitmproxy-macos` 0.12.16 (MIT) и его хеш. SBOM отдельно учитывает архив Mitmproxy Redirector 2.0. |
| Адаптер локального перехвата | [Сборка](../../Backend/native/build.sh) и [подготовка исходников](../../Backend/native/prepare.py) берут часть mitmproxy/mitmproxy_rs 0.12.16 (`029c0b30bcd4`, MIT), добавляют мост Python и проверки другой стороны соединения. Результат: `mitmproxy_rs.abi3.so`. Системное расширение поставщика при этом не меняется. |

[Адаптер](../../Backend/native/Cargo.toml) напрямую использует локальный `mitmproxy`, `anyhow`, `log`, `pyo3` 0.29.2, `pyo3-async-runtimes` и `tokio`. [Модуль перехвата](../../Backend/native/capture/Cargo.toml) также подключает `prost`, `tokio-util`, `futures-util`, `tempfile` и сборочную зависимость `cc`. Версии фиксирует отдельный [Backend/native/Cargo.lock](../../Backend/native/Cargo.lock).

macOS 15.0 и новее предоставляет AppKit, SwiftUI, Network, SystemConfiguration, Security, CryptoKit, ServiceManagement и SQLite для [истории](../../Sources/FlowMeter/HistoryStore.swift). Версии системных библиотек зависят от установленной ОС.

## Linux

[Состав пакетов](../../Packaging/linux/notices.py): полный `flow` содержит `flow`, `flowctl`, `flowd`, `flow-netd`, sing-box и Xray. В `flow-headless` входят CLI, оба демона и sing-box. Отдельные `flow-ui` и `flow-xray` требуют `flow-headless` той же версии. В таблице SBOM выше указан полный пакет.

| Манифесты | Прямые внешние зависимости Rust |
|---|---|
| [flowd](../../linux/flowd/Cargo.toml), [flowctl](../../linux/flowctl/Cargo.toml) | Оба используют `serde_json`, `zbus` 6.12.0 и `futures-lite`. Демон также использует `libc`, `serde`, `signal-hook`, `url`, `zeroize`, `async-io`. |
| [flow-ui](../../linux/flow-ui/Cargo.toml) | `gtk4` 0.9.7, `libadwaita` 0.7.2, `libc`, `serde_json`. |
| [Общие модули](../../crates) | `flow-policy` и `flow-protocol` используют `serde` и `serde_json`, протокол также использует `libc`. `flow-formats` добавляет к сериализации `base64`, `percent-encoding`, `uuid`. `flow-history` использует `serde`, `serde_json`, `libc` и `rusqlite` 0.44.0. Через `libsqlite3-sys` 0.41.0 в `flowd` входит SQLite 3.55.0 (общественное достояние). |

[Требования DEB и RPM](../../Packaging/linux/package.py) включают glibc ≥ 2.36, libgcc, systemd с PAM, D-Bus, polkit, curl, сертификаты CA, `setsid`, iproute и nftables. `systemd-resolved` указан в `Suggests`. Для интерфейса нужны GTK ≥ 4.8, libadwaita ≥ 1.2, GLib, Pango, Cairo и GdkPixbuf. Полный пакет дополнительно требует `secret-tool`. Эти компоненты устанавливает дистрибутив.

## Лицензии и контрольные суммы

[MIT для Flow](../../LICENSE) распространяется на собственный код отдельного приложения. Для стороннего кода и изменений в составе движков действуют соответствующие лицензии. В `Flow.app/Contents/Resources` см. `VPNEngine/`, `Backend/`, `FlowPolicy-LICENSES.txt` и `Flow-LICENSE.txt`. В Linux см. `usr/share/doc/<пакет>/notices/`. Перед распространением проверьте тексты лицензий, уведомления, доступность соответствующего исходного кода и патчей. Метки лицензий в SBOM не подтверждают выполнение этих условий.

[Генератор SBOM](../../Scripts/security/inventory.py) учитывает разные объекты проверки:

- Для программ хеш относится к файлу в проверенной сборке. Для `flow-policy` на Mac это хеш статического архива, для адаптера берутся конечные байты `.so`.
- Для пакетов crates.io это суммы архивов из Cargo.lock. [macOS](../../Scripts/policy-notices.py) и [Linux](../../Packaging/linux/notices.py) учитывают зависимости сборки и исключают связи только для разработки. Состав по архитектуре может быть уже полного файла блокировки.
- [Для Go](../../linux/engines/pins/notices.py) SHA-256 относится к исходному ZIP, `flow:go:sum` к нормализованному содержимому. Для изменённого `sing-tun` на Mac см. `modified` и `flow:patches`. Для остальных исходников смотрите `flow:hash:scope`, например `sqlite3.c`.

У ряда локальных модулей и стандартной библиотеки Go нет собственного хеша. В перечнях нет полной детализации вложенных компонентов готовых архивов Python и Redirector, системных библиотек и среды сборки.

## Что проверено

Для сборки 59 см. [проверки GitHub Actions](https://github.com/therealacaii/Flow/actions/runs/53206498870). В таблице ниже приведены локальные результаты для комплекта 58 от 2026-12-30 (UTC). Даты баз указаны отдельно.

| Проверка | Результат для указанных версий |
|---|---|
| `govulncheck` v1.11.0, [анализ бинарных файлов](../../Scripts/security/scan-go.py) | База обновлена 2026-12-16. SHA-256 двух движков на четырёх платформах совпали с SBOM. Во всех восьми результатах пусты списки совпадений по символам, пакетам и модулям. |
| `cargo audit` | Итоговые отчёты: 179 записей основного файла и 56 у адаптера, без совпадений и предупреждений. В базе RustSec 1712 записей, дата обновления отсутствует. |
| `cargo deny` | Локальные проверки `licenses`, `sources` и `bans` завершились с кодом 0. Для каждого набора есть три предупреждения о нескольких версиях, у адаптера также осталось неиспользуемое разрешение лицензии. Проверка бюллетеней локально проводилась через `cargo audit`. |
| `pip-audit` | В итоговом отчёте по `mitmproxy-macos` и отдельной проверке 30 пакетов инструментов совпадений нет. Дата базы не указана. Проверка wheel не охватывает внутренний состав Redirector. |
| OSV SwiftURL | Среди 68 записей нет совпадений по имени `jpsim/Yams`. Последнее изменение записи: 2026-12-15. Проверка по имени не охватывает libyaml отдельно. |

В [основном Cargo.lock](../../Cargo.lock) есть `syn` 2.0.119 и 3.0.12, `windows-link` 0.2.1 и 0.101.0, `windows-sys` 0.59.0, 0.61.2 и 0.101.0. В [файле адаптера](../../Backend/native/Cargo.lock) набор такой же без `windows-sys` 0.59.0. Наличие зависимостей Windows в файле блокировки не означает поставку клиента Windows.

В [результатах сканеров](../reports/2.7.2-58/supporting/scans.json) раздел `earlier` содержит исходные отрицательные результаты. До обновления `govulncheck` нашёл по 44 совпадения по символам в sing-box для Mac, по 31 в sing-box для Linux и по 15 в Xray на каждой цели. В прежнем наборе Rust из 184 записей отмечены `RUSTSEC-2026-0459` и три предупреждения о прекращении сопровождения. Сверяйте конкретные SHA-256: эти двоичные файлы и варианты сравнения производительности могут различаться. Совпадение по символу или версии не подтверждает достижимость проблемы в Flow.

Внутренняя проверка 58 охватывала манифесты, сценарии упаковки и локальные результаты. Для неё GitHub Actions не запускали. Внешнего аудита не было. Сканеры ограничены содержимым своих баз и не исключают ошибок в локальных изменениях.

## Проверка и обновление

Для [проверки выпуска 59](../quality/REPRODUCIBLE-BUILDS.md) используйте ведомость выпуска. Следующие команды проверяют фиксацию версий, ссылки и [контрольные суммы локального комплекта 58](../reports/2.7.2-58/checksums.sha256). Запустите их из корня репозитория, указав в `FLOW_ARTIFACTS` абсолютный путь к каталогу `artifacts` комплекта 58. Для каждого файла ожидается `OK`.

```bash
python3 -B Scripts/security/validate.py
manifest="$PWD/Docs/reports/2.7.2-58/checksums.sha256"
(cd "$FLOW_ARTIFACTS" && shasum -a 256 -c "$manifest")
```

В подготовленном окружении CI [validate-bom.py](../../Scripts/security/validate-bom.py) сверяет структурные ограничения CycloneDX 1.5 по локальным схемам из `cyclonedx-python-lib` 11.14.0. SHA-256 трёх схем закреплены в скрипте. Проверка форматов строк URI, дат и электронной почты отключена. Проверку файлов программы по контрольным суммам выполняйте отдельно.

Для обновления зависимости:

1. Сверьте источник, ревизию, лицензию и SHA-256. Обновите соответствующий манифест и файл блокировки. Для Yams обновите проверяемые хеши, для Go также проверьте `sources.sh`, оба набора модулей, `ENGINES` и применимость патчей.
2. Сравните прямые и транзитивные зависимости. Из корня повторите команды [security.yml](../../.github/workflows/security.yml) в подготовленной среде с доступом к базам. [deny.toml](../../deny.toml) задаёт правила для Rust. [Инструменты Python](../../Scripts/security/requirements.txt) устанавливаются отдельно от среды приложения.

   ```bash
   for root in . Backend/native; do
     cargo audit --file "$root/Cargo.lock"
     cargo deny --workspace --locked --manifest-path "$root/Cargo.toml" --config "$PWD/deny.toml" check advisories bans licenses sources
   done
   python3 -B Scripts/security/check-swift.py --checkout .build/checkouts/Yams
   python3 -B Scripts/security/check-swift.py
   pip-audit --disable-pip --no-deps -r Backend/requirements.lock
   pip-audit --disable-pip --no-deps -r Scripts/security/requirements.txt
   ```

3. После сборки каждой архитектуры повторите `scan-go.py` и `inventory.py` по [check.yml](../../.github/workflows/check.yml) и [linux.yml](../../.github/workflows/linux.yml). Сравните хеши движков, версии, патчи и уведомления. Разберите расхождения до обновления сводного SBOM и контрольных сумм. Зафиксируйте даты баз и результаты CI отдельно.
