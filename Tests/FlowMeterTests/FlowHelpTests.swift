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

    @Test func contentsMirrorWorkspaceAndSectionNamesOpenTheRightArticle() {
        for language in FlowLanguage.allCases {
            let articles = FlowHelpArticle.articles(for: language)
            let sections = articles.filter { $0.id.group == .sections }
            let names = language == .russian ? WorkspacePage.allCases.map(\.rawValue)
                : ["History", "Diagnostics", "Limits", "VPN"]
            #expect(sections.map(\.title) == names)
            #expect(sections.map { $0.id.symbol } == WorkspacePage.allCases.map(\.symbol))
            for section in sections {
                let result = FlowHelpArticle.search(articles, terms: FlowHelpArticle.terms(for: section.title))
                #expect(result.first?.id == section.id)
                #expect(section.id.relatedTopics.allSatisfy { id in articles.contains { $0.id == id } })
            }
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
            (.english, "choose a server", .firstConnection),
            (.english, "limit an app", .limits),
            (.english, "record connections", .siteRoute),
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
