# Сборка Flow из исходников

Для сборки нужны Xcode со Swift 6.2 или новее, uv и Go. Минимальная версия системы для запуска Flow 2.6.0 на Apple Silicon — macOS 15.0. Система сборки может быть новее: скрипт задаёт цель для sing-box и C-помощника из `Packaging/Info.plist` и сверяет минимальную версию в собранных бинарниках перед подписью. При первой сборке скрипт проверяет SHA-256 архива CPython 3.12.16 для архитектуры Mac, а uv устанавливает пакеты с хешами из requirements.lock. Скрипт сверяет SHA-256 исходников sing-box 1.14.4 и собирает ядро для текущего Mac. В сборку входят поправки для определения владельца соединения и выбора сетевого интерфейса при переходе между Ethernet и Wi-Fi. Для Xray 26.11.9 скрипт сверяет SHA-256 архива релиза. Лицензии, патчи и ссылки на исходники входят в приложение.

Из корня репозитория выполните те же проверки, что и [релизный CI](../.github/workflows/check.yml). Сначала соберите приложение: тесты используют ядра и интерпретатор Python из его пакета. Для этих проверок не требуется устанавливать или открывать Flow.

```sh
./Scripts/build-app.sh
helpers="$PWD/build/Flow.app/Contents/Helpers"
FLOWMETER_TEST_SING_BOX="$helpers/sing-box" FLOWMETER_TEST_XRAY_HELPERS="$helpers" \
  POTOK_TUNNEL_QA_CORE="$helpers/sing-box" POTOK_HAPP_SYNTHETIC_CORE="$helpers/sing-box" swift test --no-parallel
"build/Flow.app/Contents/Resources/Backend/runtime/bin/python3" -B -m unittest discover -s Backend
```

Скрипт собирает пакет для архитектуры текущего Mac и подписывает его локально. Чтобы собрать Flow с поддержкой однократного разрешения системного VPN, укажите установленный в Связке ключей сертификат Developer ID Application в переменной `FLOW_SIGNING_IDENTITY`. Не меняйте Bundle ID при обновлении, чтобы сохранить доступ к существующему ключу VPN-профилей.

Для публичной сборки скрипт также подписывает вложенный интерпретатор Python и его загружаемые библиотеки. После упаковки отправьте образ на нотариализацию со своей учётной записью разработчика и приложите полученный билет. Перед публикацией проверьте установку на чистом Mac с обычной политикой Gatekeeper и регистрацию постоянного помощника.

Для интерфейса используются SwiftUI и AppKit. [Материалы Apple](https://developer.apple.com/design/human-interface-guidelines/materials) · [NWPathMonitor](https://developer.apple.com/documentation/network/nwpathmonitor) · [Local Capture в mitmproxy](https://docs.mitmproxy.org/stable/concepts/modes/#local-capture)

Ночной сетевой тест использует выделенный Apple Silicon runner с меткой `flow-qa` и выключенным гостем `flow-killswitch-qa`. Укажите абсолютный путь к обёртке Tart в переменной репозитория `FLOW_TART` и включите задание через `FLOW_TART_ENABLED=true`. Воркфлоу запускает только код основной ветки.

При наличии Developer ID Application создайте DMG из подписанной сборки. Команды для владельца сохранённого профиля notarytool:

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

Чтобы увидеть минимум собственного бинарника на Apple Silicon, выполните `xcrun vtool -show-build build/Flow.app/Contents/Helpers/sing-box` и найдите поле `minos`. Оно задаёт нижнюю границу для загрузчика, но не заменяет проверку установленного пакета на нужной версии macOS.

## Публикация в GitHub Releases

В PR с новой версией измените `CFBundleShortVersionString` и увеличьте `CFBundleVersion` в `Packaging/Info.plist`. Для исправлений увеличивается третье число версии, для новых функций — второе. После слияния в `main` GitHub Actions собирает чистый коммит, запускает тесты, упаковывает проверенное приложение и публикует тег `vX.Y.Z` с файлом `Flow-X.Y.Z.dmg`. Главная ссылка в README ведёт на последний стабильный выпуск.

Для локальной проверки упаковки используйте `Scripts/package-release.sh build/Flow.app build/distribution`. Предварительную сборку из PR можно опубликовать отдельно с флагами `--prerelease --latest=false` и отдельным тегом конкретного коммита.
