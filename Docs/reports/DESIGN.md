# Отчёт о сборке Flow / Flow build report

[Руководство](README.md) · [Guide](README.en.md) · [HTML](../../Scripts/reports/index.html) · [CSS](../../Scripts/reports/report.css) · [JavaScript](../../Scripts/reports/report.js)

## Как читать экран

Первый экран отвечает на вопрос, где допустимо проверять сборку. Версия и ограничения идут перед сводкой. Строка платформы открывает условия проверки. Из замечания можно перейти к конкретному испытанию, из графика или сравнения к выбранным измерениям, затем к исходному JSON. Таблица сохраняет подлинные единицы и пропуски. У каждого статуса есть текст.

В разделе «Данные и права» [локальный преобразователь](../../Scripts/reports/guide.py) разбирает используемые в проекте стрелки Mermaid. Трафик и команды разделены подзаголовками, стилем линий и цветом. У каждой связи есть текстовые отправитель и получатель. Рендеринг не требует скриптов Mermaid или удалённого сервиса.

График UDP переходит на логарифмическую шкалу, если максимальная задержка больше минимальной более чем в 100 раз. Соседние отметки отличаются в десять раз. Квадрат показывает отдельный sing-box, круг показывает Flow. Значения рядов подписаны и при печати.

В «Проверках» сводка Linux сохраняет исходные числа основной серии. Под ней фильтр «Серия» отделяет повторы, ранние опыты, локальные запуски команд CI и измерения. При выборе результата остаются действующими поиск, система, архитектура и серия. Ссылки между исходным испытанием и повторами открывают нужную страницу с фокусом на записи.

На широком экране разделы видны слева. При ширине до 51 rem оглавление открывается кнопкой «Разделы». Escape возвращает фокус на неё. При ширине до 33 rem сравнения занимают отдельные строки. Широкая таблица прокручивается внутри собственной области. Клавиша Tab сначала открывает ссылку «К содержанию». При смене языка сохраняются выбранные условия и раскрытые записи. Печать раскрывает текущие строки, сохраняя фильтры и страницы.

## Reading the screen

The version and testing restrictions appear before the totals. Select a platform to review its scope, or follow a finding to its test. A chart or comparison opens the exact rows it uses. Each measurement links to raw JSON and retains its unit and missing count. Status labels remain readable without color.

In Data and access, the [offline converter](../../Scripts/reports/guide.py) reads the project’s Mermaid arrow syntax. Headings, line style and color distinguish traffic from commands. Each link has sender and receiver labels. Rendering needs no Mermaid scripts or hosted service.

The UDP plot switches to a logarithmic scale when maximum latency exceeds 100 times the minimum. Each tick represents a tenfold increase. Squares show standalone sing-box and circles show Flow. The printed chart labels each series alongside the values.

In Checks, the Linux summary keeps the original main run counts. Below it, Run separates repeats, earlier trials, local CI checks and benchmarks. Selecting an outcome preserves the search, system, architecture and run filters. Links between an original test and its repeats open the right page and focus the record.

Navigation sits on the left on wide displays. At 51 rem the Sections button opens the contents. Escape returns focus to the button. At 33 rem comparisons stack. The wide table scrolls within its own keyboard-accessible region. Tab first reaches “Skip to content”. Switching languages preserves filters and expanded records. Printing expands the current rows and retains filters and pagination.

## Оформление / Visual reference

| Назначение / Role | Светлая / Light | Тёмная / Dark |
|---|---|---|
| Страница / Page | `#ffffff` | `#171d23` |
| Текст / Text | `#19232e` | `#edf2f6` |
| Подписи / Secondary text | `#505f6d` | `#b3c2d0` |
| Навигация / Navigation | `#f2f5f7` | `#202931` |
| Действия / Actions | `#075fa8` | `#86c9ff` |
| Сравнение / Reference | `#73869c` | `#899bb2` |
| Кандидат / Candidate | `#00737e` | `#67d8de` |
| Фокус / Focus | `#0863cc` | `#92cfff` |

Шрифт системный, цифры табличные. Значки действий заданы контурами SVG. Единственное растровое изображение встроено в HTML: [значок Flow](../images/flow-icon.png) из репозитория, SHA-256 `1f01a8aabec1891a7d777822d12869ff8328785dc2abcc52212e064d0f04de0c`. Для печати используется светлая палитра. Режим уменьшения движения исключает переходы.

The report uses a system typeface, tabular figures and inline SVG controls. The repository’s [Flow icon](../images/flow-icon.png), identified by the digest above, is the only embedded raster image. Print uses a light palette. Reduced motion disables transitions.
