# Сборка Flow из исходников

[English](build.en.md)

Для пакета macOS нужны Xcode со Swift 6.2 или новее, Go 1.27.5, Python 3.11 или новее, uv и Rust 1.95.0 с Cargo и целевой архитектурой Darwin. Rust нужен для библиотеки правил и локального адаптера захвата трафика. См. также [сборку Linux](../linux/build.md) и [проверку происхождения файлов](quality/REPRODUCIBLE-BUILDS.md).

В [Info.plist](../Packaging/Info.plist) задан минимум macOS 15.0. Скрипты сверяют SHA-256 архивов CPython 3.12.16, mitmproxy_rs 0.12.16, sing-box 1.14.12 и Xray 26.12.22. Подписанный поставщиком Redirector входит в `mitmproxy-macos` из [requirements.lock](../Backend/requirements.lock). В пакет входят лицензии, сведения об исходниках и перечни компонентов. [Состав и ограничения проверки](security/DEPENDENCIES.md).

Из корня чистой рабочей копии выполните проверки для текущей архитектуры. Нужен свежий абсолютный путь к `Flow.app`; существующее приложение скрипт не заменит. Тесты используют ядра и интерпретатор Python из собранного пакета. Устанавливать или открывать приложение не нужно.

```sh
(
set -e
export RUSTUP_TOOLCHAIN=1.95.0
export FLOW_TARGET_ARCH="$(uname -m)"
export FLOW_APP_OUTPUT="$PWD/build/qa-$FLOW_TARGET_ARCH/Flow.app"
export CARGO_PROFILE_DEV_BUILD_OVERRIDE_STRIP=none CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=none
FLOW_POLICY_ARCHIVE="$(bash Scripts/build-policy.sh "$FLOW_TARGET_ARCH")"
export FLOW_POLICY_ARCHIVE
./Scripts/build-app.sh
helpers="$FLOW_APP_OUTPUT/Contents/Helpers"
FLOWMETER_TEST_SING_BOX="$helpers/sing-box" FLOWMETER_TEST_XRAY_HELPERS="$helpers" \
  POTOK_TUNNEL_QA_CORE="$helpers/sing-box" POTOK_HAPP_SYNTHETIC_CORE="$helpers/sing-box" swift test --no-parallel
"$FLOW_APP_OUTPUT/Contents/Resources/Backend/runtime/bin/python3" -B -m unittest discover -s Backend
"$FLOW_APP_OUTPUT/Contents/Resources/Backend/runtime/bin/python3" -I -B Scripts/qa/upgrade-mac.py "$FLOW_TARGET_ARCH"
out="$(dirname "$FLOW_APP_OUTPUT")"
version="$(plutil -extract CFBundleShortVersionString raw Packaging/Info.plist)"
Scripts/package-release.sh "$FLOW_APP_OUTPUT" "$out"
bash Scripts/qa/verify-dmg.sh "$out/Flow-$version.dmg" "$FLOW_TARGET_ARCH" --static
if [ "$FLOW_TARGET_ARCH" = x86_64 ]; then
  test ! -d "$out/Flow-$version-x86_64.dmg"
  mv -n "$out/Flow-$version.dmg" "$out/Flow-$version-x86_64.dmg"
  test ! -e "$out/Flow-$version.dmg"
fi
)
```

`upgrade-mac.py` требует историю Git с коммитом выпуска 2.7.1 (`c5b567f`). Скрипт по очереди открывает временные базы истории и квот старым и новым кодом. Рабочие данные и Связка ключей в проверке не участвуют.

Обычная команда `swift test` без `FLOW_POLICY_ARCHIVE` проверяет нативный прогноз Swift. Тесты общего формата и меню переноса доступны при подключении библиотеки. Для готового архива укажите абсолютный путь к `libflow_policy.a`. Рядом нужны `libflow_policy.notices.txt` с SHA-256 того же файла и `libflow_policy.cdx.json`. Общую библиотеку можно собрать в Linux с установленными целями `aarch64-apple-darwin` и `x86_64-apple-darwin`.

### Проверить сборку для Intel на Apple Silicon

Собирайте архитектуры по очереди: SwiftPM использует общую папку продуктов. Для запуска Intel-тестов на Apple Silicon нужна Rosetta. На машине сборки должен быть установлен Rust target `x86_64-apple-darwin`, если нет готовой библиотеки. Укажите новый путь для каждого комплекта.

```sh
(
set -e
export RUSTUP_TOOLCHAIN=1.95.0
export FLOW_TARGET_ARCH=x86_64 FLOW_CROSS_TESTS=1
export CARGO_PROFILE_DEV_BUILD_OVERRIDE_STRIP=none CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=none
export FLOW_APP_OUTPUT="$PWD/build/Intel/Flow.app"
FLOW_POLICY_ARCHIVE="$(bash Scripts/build-policy.sh "$FLOW_TARGET_ARCH")"
export FLOW_POLICY_ARCHIVE
Scripts/build-app.sh
bash Scripts/qa/test-intel-mac.sh "$FLOW_APP_OUTPUT"
bash Scripts/qa/test-intel-mac.sh "$FLOW_APP_OUTPUT" release
"$FLOW_APP_OUTPUT/Contents/Resources/Backend/runtime/bin/python3" -B -m unittest discover -s Backend
"$FLOW_APP_OUTPUT/Contents/Resources/Backend/runtime/bin/python3" -I -B Scripts/qa/upgrade-mac.py x86_64
out="$(dirname "$FLOW_APP_OUTPUT")"
version="$(plutil -extract CFBundleShortVersionString raw Packaging/Info.plist)"
Scripts/package-release.sh "$FLOW_APP_OUTPUT" "$out"
bash Scripts/qa/verify-dmg.sh "$out/Flow-$version.dmg" "$FLOW_TARGET_ARCH" --static
test ! -d "$out/Flow-$version-x86_64.dmg"
mv -n "$out/Flow-$version.dmg" "$out/Flow-$version-x86_64.dmg"
test ! -e "$out/Flow-$version.dmg"
)
```

Для автономной сборки `FLOW_MAC_ASSETS` задаёт каталог с архивом CPython для выбранной архитектуры и одним wheel `mitmproxy-macos`. В `FLOW_ENGINE_CACHE` укажите абсолютный путь к каталогу с архивами исходников обоих движков. Даже при смене этого каталога скрипт ищет лицензию в `.build/vpn-engine-check/GPL-3.0.txt` от корня проекта. В `FLOW_CAPTURE_CACHE` нужен `mitmproxy_rs-0.12.16.tar.gz`. Подготовьте модули Go, Cargo и SwiftPM по закреплённым версиям. Отсутствующий архив некоторые скрипты попытаются получить по HTTPS. Для воспроизведения без сети используйте уже заполненный кеш в изолированной среде.

`Scripts/qa/verify-dmg.sh` открывает образ только для чтения, сверяет версию, сборку, архитектуру, подпись, хеши помощников и наличие функций Rust в основном процессе. Режим `--trusted-runtime` запускает Python из образа. Используйте его только для доверенной сборки после статической проверки.

### Подпись и разрешения macOS

По умолчанию скрипт собирает пакет для архитектуры текущего Mac и подписывает его локально. Оба локальных образа 2.7.2 (58) содержат приложения с подписью ad hoc, без нотариализации Apple. Чтобы собрать Flow с поддержкой однократного разрешения системного VPN, укажите установленный в Связке ключей сертификат Developer ID Application в переменной `FLOW_SIGNING_IDENTITY`. Не меняйте Bundle ID при обновлении, чтобы сохранить доступ к существующему ключу VPN-профилей.

Для публичной сборки скрипт также подписывает вложенный интерпретатор Python и его загружаемые библиотеки. После упаковки отправьте образ на нотариализацию со своей учётной записью разработчика и приложите полученный билет. Перед публикацией проверьте установку на чистом Mac с обычной политикой Gatekeeper и регистрацию постоянного помощника.

Для интерфейса используются SwiftUI и AppKit. [Материалы Apple](https://developer.apple.com/design/human-interface-guidelines/materials) · [NWPathMonitor](https://developer.apple.com/documentation/network/nwpathmonitor) · [Local Capture в mitmproxy](https://docs.mitmproxy.org/stable/concepts/modes/#local-capture)

Ночной сетевой тест использует выделенный Apple Silicon runner с меткой `flow-qa` и выключенным гостем `flow-killswitch-qa`. Укажите абсолютный путь к обёртке Tart в переменной репозитория `FLOW_TART` и включите задание через `FLOW_TART_ENABLED=true`. Воркфлоу запускает только код основной ветки.

При наличии Developer ID Application создайте DMG из подписанной сборки. Задайте `FLOW_DMG` (путь к готовому образу) и `FLOW_NOTARY_PROFILE` (имя сохранённого профиля notarytool). Выполните первую команду и дождитесь статуса `Accepted`, прежде чем выполнять остальные:

```sh
xcrun notarytool submit "$FLOW_DMG" --keychain-profile "$FLOW_NOTARY_PROFILE" --wait
xcrun stapler staple "$FLOW_DMG"
xcrun stapler validate "$FLOW_DMG"
hdiutil verify "$FLOW_DMG"
```

Переходите к stapling после статуса Accepted. У временного помощника ad hoc хеши находятся в том же пакете приложения. Для управляемого распространения используйте Developer ID и постоянный подписанный сервис.

## Совместимость с macOS на Apple Silicon

Опубликованный `Flow-2.5.22.dmg` требует macOS 26.0. В образе минимум `26.0` записан в arm64-бинарники `FlowMeter`, `FlowVPNService`, `FlowVPNHost` и `sing-box`; у `xray` указан `13.0`. Изменения одного `LSMinimumSystemVersion` недостаточно.

Минимальная поддерживаемая система для 2.6.0 — macOS 15 Sequoia. На macOS 15.8.2 приложение запустилось из DMG; прошли тесты с VPN-ядрами из пакета и Python-тесты модуля ограничений. На Sequoia интерфейс использует системные стили кнопок, а начиная с macOS 26 — Liquid Glass. Пробная сборка для Sonoma компилировалась, но её работу на macOS 14 не проверяли.

Для локальной сборки 2.7.2 (58) запуск на macOS 15 и 26 не проверяли. [Проверенные конфигурации](quality/COMPATIBILITY.md).

Чтобы увидеть минимум собственного бинарника на Apple Silicon после первого примера, выполните `xcrun vtool -show-build build/qa-arm64/Flow.app/Contents/Helpers/sing-box` и найдите поле `minos`. Оно задаёт нижнюю границу для загрузчика, но не заменяет проверку установленного пакета на нужной версии macOS.

## Публикация в GitHub Releases

В PR с новой версией измените `CFBundleShortVersionString` и увеличьте `CFBundleVersion` в `Packaging/Info.plist`. После слияния в `main` [GitHub Actions](../.github/workflows/check.yml) запускает проверки. Подготовка черновика требует отдельного ручного запуска из `main` с точной версией в `draft_version` и успешного завершения зависимых заданий. Публикация требует отдельного решения владельца по [контрольному списку](quality/RELEASE-CHECKLIST.md).

Для публикации проверенного черновика запустите тот же процесс из `main` с той же версией и `publish_digest`. Это SHA-256 ведомости из 21 строки в формате `хеш`, два пробела, имя файла и перевод строки, отсортированной при `LC_ALL=C`. Сверьте его с `Draft manifest SHA-256` в сводке задания. Публикация повторно проверяет файлы, аттестации и коммит без пересборки.

`package-release.sh` принимает путь к приложению и каталог вывода. Он создаёт `Flow-X.Y.Z.dmg` для обеих архитектур. Держите образы в разных каталогах. После проверки примеры выше сохраняют имя для Apple Silicon и переименовывают образ Intel в `Flow-X.Y.Z-x86_64.dmg`. Если такое имя занято, `mv -n` оставляет оба файла на месте, а `test` завершает блок с ошибкой. После переименования обновите пути в ведомости и сверьте хеши. [Как собрать отчёт](reports/README.md).
