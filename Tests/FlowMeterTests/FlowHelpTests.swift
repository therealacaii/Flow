import Testing
@testable import FlowMeter

struct FlowHelpTests {
    @Test func bothBundledGuidesContainAllTopics() throws {
        for language in FlowLanguage.allCases {
            let articles = FlowHelpArticle.articles(for: language)
            #expect(articles.map(\.id) == FlowHelpTopic.allCases)
            let first = try #require(articles.first)
            #expect(first.title == (language == .russian ? "Начните здесь" : "Start here"))
            #expect(articles.allSatisfy { !$0.content.isEmpty })
        }
    }

    @Test func routeLabelsAndTimersMatchTheCurrentForms() throws {
        for language in FlowLanguage.allCases {
            let articles = FlowHelpArticle.articles(for: language)
            let text = articles.flatMap(\.content).joined(separator: "\n")
            let terms = language == .russian
                ? ["По действующим правилам", "По сохранённым правилам", "По черновику", "До смены сети",
                   "До запуска Flow", "15 минут после включения", "12 часов", "30 минут"]
                : ["Under active rules", "Under saved rules", "Under the draft rules", "Before network change",
                   "Previous session", "15 minutes after activation", "12 hours", "30 minutes"]
            for term in terms {
                #expect(text.contains(term), "Missing from the guide: \(term)")
            }
        }
    }

    @Test func contentsMirrorWorkspaceAndSectionNamesOpenTheRightArticle() {
        for language in FlowLanguage.allCases {
            let articles = FlowHelpArticle.articles(for: language)
            let sections = articles.filter { $0.id.group == .sections }
            let names = language == .russian ? WorkspacePage.allCases.map(\.rawValue)
                : ["Traffic", "Diagnostics", "Limits", "VPN"]
            #expect(sections.map(\.title) == names)
            #expect(sections.map { $0.id.symbol } == WorkspacePage.allCases.map(\.symbol))
            for section in sections {
                let result = FlowHelpArticle.search(articles, terms: FlowHelpArticle.terms(for: section.title))
                #expect(result.first?.id == section.id)
                #expect(section.id.relatedTopics.allSatisfy { id in articles.contains { $0.id == id } })
            }
        }
    }

    @Test func trafficGuideCoversLiveUsagePeriodsAndRecording() throws {
        for language in FlowLanguage.allCases {
            let articles = FlowHelpArticle.articles(for: language)
            let traffic = try #require(articles.first { $0.id == .history })
            #expect(traffic.title == (language == .russian ? "Трафик" : "Traffic"))
            #expect(traffic.id.symbol == "waveform.path.ecg")
            let text = traffic.content.joined(separator: "\n")
            let labels = language == .russian
                ? ["Сейчас", "Сегодня", "7 дней", "30 дней", "Свой период", "15 мин", "Час",
                   "24 часа", "Вчера", "Показать", "Сравнить", "Весь график", "Замерить действие"]
                : ["Now", "Today", "7 days", "30 days", "Custom range", "15 min", "Hour",
                   "24 hours", "Yesterday", "Show", "Compare", "Full graph", "Record activity"]
            for label in labels {
                #expect(text.contains(label), "Missing from the traffic guide: \(label)")
            }
            let recording = try #require(articles.first { $0.id == .measurement })
            let back = language == .russian ? "К трафику" : "Back to traffic"
            #expect(recording.content.contains { $0.contains(back) })
        }
    }

    @Test func panelGuideListsTheActualKeyboardShortcutsInBothLanguages() throws {
        for language in FlowLanguage.allCases {
            let articles = FlowHelpArticle.articles(for: language)
            let panel = try #require(articles.first { $0.id == .panel })
            let text = panel.content.joined(separator: "\n")
            let sections = articles.filter { $0.id.group == .sections }
            let shortcuts = text.matches(of: /⌘[0-9]+/).map { String($0.output) }
            #expect(shortcuts == WorkspacePage.allCases.indices.map { "⌘\($0 + 1)" })
            for (index, topic) in sections.enumerated() {
                #expect(text.contains("**\(topic.title)** (⌘\(index + 1),"))
            }
        }
    }

    @Test func commonSearchesLeadToActionableArticles() {
        let cases: [(FlowLanguage, String, FlowHelpTopic)] = [
            (.russian, "не подключается", .troubleshooting),
            (.russian, "  ВЫБРАТЬ    СЕРВЕР  ", .firstConnection),
            (.russian, "ограничить скорость", .limits),
            (.russian, "записать соединения", .siteRoute),
            (.russian, "история", .history),
            (.russian, "свой период", .history),
            (.russian, "сравнить расход", .history),
            (.russian, "контроль интернет-трафика", .vpnTraffic),
            (.english, "choose a server", .firstConnection),
            (.english, "limit an app", .limits),
            (.english, "record connections", .siteRoute),
            (.english, "history", .history),
            (.english, "custom range", .history),
            (.english, "compare usage", .history),
            (.english, "internet traffic control", .vpnTraffic),
            (.english, "won’t connect", .troubleshooting)
        ]
        for (language, query, topic) in cases {
            let articles = FlowHelpArticle.articles(for: language)
            let results = FlowHelpArticle.search(articles, terms: FlowHelpArticle.terms(for: query))
            #expect(results.first?.id == topic)
        }
    }

    @Test func fullTextSearchCombinesTermsAndIgnoresAccents() throws {
        let articles = FlowHelpArticle.articles(for: .english)
        let limits = try #require(articles.first { $0.id == .limits })
        #expect(limits.matches(FlowHelpArticle.terms(for: " DÓWNLOAD   matching ")))
        #expect(!limits.matches(FlowHelpArticle.terms(for: "download subscription")))
        #expect(FlowHelpArticle.search(articles, terms: []).map(\.id) == FlowHelpTopic.allCases)
    }
}
