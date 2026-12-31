import Foundation

enum FlowHelpGroup: String, CaseIterable {
    case introduction = "Flow"
    case sections = "Разделы"
    case guides = "Пошаговые инструкции"
    case reference = "Справочник"

    var title: String { tr(verbatim: rawValue) }
}

enum FlowHelpTopic: CaseIterable {
    case start, panel
    case history, routes, limits, firstConnection
    case measurement, quota, servers, vpnTraffic, proxy, siteRoute
    case settings, permissions, troubleshooting, glossary

    var symbol: String {
        switch self {
        case .start: "house"
        case .panel: "menubar.rectangle"
        case .firstConnection: WorkspacePage.vpn.symbol
        case .servers: "server.rack"
        case .vpnTraffic: "point.3.connected.trianglepath.dotted"
        case .proxy: "network"
        case .siteRoute: "signpost.right"
        case .measurement: "stopwatch"
        case .quota: "hourglass"
        case .permissions: "lock.shield"
        case .glossary: "character.book.closed"
        case .history: WorkspacePage.history.symbol
        case .routes: WorkspacePage.routes.symbol
        case .limits: WorkspacePage.rules.symbol
        case .settings: "gearshape"
        case .troubleshooting: "questionmark.circle"
        }
    }

    var relatedTopics: [Self] {
        switch self {
        case .history: [.measurement]
        case .routes: [.siteRoute]
        case .limits: [.quota]
        case .firstConnection: [.servers, .vpnTraffic, .proxy, .siteRoute]
        default: []
        }
    }

    var group: FlowHelpGroup {
        switch self {
        case .start, .panel: .introduction
        case .history, .routes, .limits, .firstConnection: .sections
        case .measurement, .quota, .servers, .vpnTraffic, .proxy, .siteRoute: .guides
        case .settings, .permissions, .troubleshooting, .glossary: .reference
        }
    }
}

struct FlowHelpArticle: Identifiable {
    let id: FlowHelpTopic
    let title: String
    let content: [String]
    private let searchText: String

    private static let russian = load(.russian)
    private static let english = load(.english)

    static func articles(for language: FlowLanguage) -> [Self] {
        switch language {
        case .russian: russian
        case .english: english
        }
    }

    static func terms(for query: String) -> [Substring] {
        normalized(query).split(whereSeparator: \.isWhitespace)
    }

    func matches(_ terms: [Substring]) -> Bool {
        terms.allSatisfy { searchText.contains($0) }
    }

    /// Prefer a matching title, then an intact phrase, before scattered word matches.
    static func search(_ articles: [Self], terms: [Substring]) -> [Self] {
        guard !terms.isEmpty else { return articles }
        let phrase = terms.joined(separator: " ")
        func rank(_ article: Self) -> Int {
            let title = normalized(article.title)
            if title == phrase { return 0 }
            if title.contains(phrase) { return 1 }
            if article.content.contains(where: { $0.hasPrefix("### ") && normalized($0).contains(phrase) }) { return 2 }
            return article.searchText.contains(phrase) ? 3 : 4
        }
        return articles.filter { $0.matches(terms) }.sorted { rank($0) < rank($1) }
    }

    private static func normalized(_ text: String) -> String {
        text.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: nil)
    }

    private static func load(_ language: FlowLanguage) -> [Self] {
        guard let url = Bundle.flowResources.url(forResource: "FlowHelp", withExtension: "md",
                                          subdirectory: nil, localization: language.rawValue),
              let guide = try? String(contentsOf: url, encoding: .utf8) else { return [] }

        // Both editions follow the topic order. Each H2 starts an article.
        let topics = FlowHelpTopic.allCases
        let chapters = guide.components(separatedBy: "\n## ").dropFirst()
        guard chapters.count == topics.count else { return [] }

        let articles: [Self] = zip(topics, chapters).compactMap { topic, chapter in
            let lines = chapter.split(whereSeparator: \.isNewline)
            guard let title = lines.first, lines.count > 1 else { return nil }
            return Self(id: topic, title: String(title), content: lines.dropFirst().map(String.init),
                        searchText: normalized(chapter))
        }
        return articles.count == topics.count ? articles : []
    }
}
