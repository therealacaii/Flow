import AppKit
import SwiftUI

struct FlowHelpView: View {
    @ObservedObject var settings: AppearanceSettings
    @Environment(\.colorSchemeContrast) private var contrast
    @State private var selected: FlowHelpTopic = .start
    @State private var query = ""
    @FocusState private var searchFocused: Bool

    private var articles: [FlowHelpArticle] { FlowHelpArticle.articles(for: settings.language) }
    private var terms: [Substring] { FlowHelpArticle.terms(for: query) }

    private var matches: [FlowHelpArticle] {
        FlowHelpArticle.search(articles, terms: terms)
    }

    private var activeArticle: FlowHelpArticle? {
        let matches = matches
        return matches.first { $0.id == selected } ?? matches.first
    }

    private var accent: Color { Color(nsColor: .systemBlue) }
    private var separator: Color { .primary.opacity(contrast == .increased ? 0.25 : 0.12) }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Image(systemName: "book.closed.fill")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(accent)
                    .frame(width: 34, height: 34)
                    .background(accent.opacity(0.11), in: .rect(cornerRadius: 8))
                    .accessibilityHidden(true)
                Text(tr("Справка Flow"))
                    .font(.title2.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 16)
                searchField
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)
            .background(Color(nsColor: .windowBackgroundColor))
            Rectangle().fill(separator).frame(height: 1)

            HStack(spacing: 0) {
                sidebar
                    .frame(width: 252)
                Rectangle().fill(separator).frame(width: 1)
                if let article = activeArticle {
                    ScrollView {
                        FlowHelpArticleView(article: article, related: articles.filter { article.id.relatedTopics.contains($0.id) },
                                            next: next(after: article)) {
                            query = ""
                            selected = $0.id
                        }
                        .frame(maxWidth: 690, alignment: .leading)
                        .padding(.horizontal, 38)
                        .padding(.vertical, 27)
                        .frame(maxWidth: .infinity, alignment: .center)
                    }
                    .flowScrollGutter(existingInset: 38)
                    .id(article.id)
                    .accessibilityLabel(article.title)
                    .background(Color(nsColor: .textBackgroundColor))
                } else {
                    if articles.isEmpty {
                        ContentUnavailableView(tr("Не удалось открыть справку"), systemImage: "book.closed")
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .background(Color(nsColor: .textBackgroundColor))
                    } else {
                        ContentUnavailableView(
                            tr("Ничего не найдено"), systemImage: "magnifyingglass",
                            description: Text(tr("Попробуйте другое слово, например «подписка» или «квота»."))
                        )
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .background(Color(nsColor: .textBackgroundColor))
                    }
                }
            }
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .environment(\.locale, settings.language.locale)
        .onChange(of: settings.language) { query = "" }
        .onChange(of: query) {
            if !terms.isEmpty, let first = matches.first { selected = first.id }
        }
    }

    private var searchField: some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            TextField(tr("Поиск в справке"), text: $query)
                .textFieldStyle(.plain)
                .focused($searchFocused)
                .accessibilityLabel(tr("Поиск в справке"))
                .flowHoverHelp(tr("Поиск по заголовкам и тексту руководства."))
            if !query.isEmpty {
                Button {
                    query = ""
                    searchFocused = true
                } label: {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(tr("Очистить поиск"))
                .flowHoverHelp(tr("Очистить поиск"))
            }
        }
        .font(.callout)
        .padding(.horizontal, 9)
        .frame(width: 224, height: 30)
        .background(Color.primary.opacity(0.055), in: .rect(cornerRadius: 8))
        .overlay {
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(searchFocused ? accent : .clear, lineWidth: 2)
                .allowsHitTesting(false)
        }
    }

    private var sidebar: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 17) {
                if terms.isEmpty {
                    ForEach(FlowHelpGroup.allCases, id: \.self) { group in
                        sidebarGroup(group.title, articles: articles.filter { $0.id.group == group })
                    }
                } else {
                    sidebarGroup(tr("Результаты поиска"), articles: matches)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 17)
        }
        .flowScrollGutter(existingInset: 10)
        .background(Color.primary.opacity(0.035))
        .accessibilityLabel(terms.isEmpty ? tr("Оглавление") : tr("Результаты поиска"))
    }

    private func sidebarGroup(_ title: String, articles: [FlowHelpArticle]) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(Color.primary.opacity(0.77))
                .accessibilityAddTraits(.isHeader)
                .padding(.horizontal, 9)
                .padding(.bottom, 4)
            ForEach(articles) { article in
                let isSelected = activeArticle?.id == article.id
                Button {
                    selected = article.id
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: article.id.symbol)
                            .foregroundStyle(isSelected ? accent : .secondary)
                            .frame(width: 18)
                            .accessibilityHidden(true)
                        Text(article.title)
                            .font(.body.weight(isSelected ? .semibold : .regular))
                            .foregroundStyle(.primary)
                    }
                    .padding(.horizontal, 9)
                    .frame(maxWidth: .infinity, minHeight: 31, alignment: .leading)
                    .background(isSelected ? accent.opacity(contrast == .increased ? 0.22 : 0.13) : .clear,
                                in: .rect(cornerRadius: 7))
                    .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
    }

    private func next(after article: FlowHelpArticle) -> FlowHelpArticle? {
        guard terms.isEmpty, let index = articles.firstIndex(where: { $0.id == article.id }) else { return nil }
        let nextIndex = index + 1
        return articles.indices.contains(nextIndex) ? articles[nextIndex] : nil
    }
}

private struct FlowHelpArticleView: View {
    let article: FlowHelpArticle
    let related: [FlowHelpArticle]
    let next: FlowHelpArticle?
    let open: (FlowHelpArticle) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(article.title)
                .font(.system(size: 32, weight: .bold))
                .accessibilityAddTraits(.isHeader)
                .padding(.bottom, 13)

            ForEach(Array(article.content.enumerated()), id: \.offset) { index, line in
                block(line, isFirst: index == 0)
                if index == 0 && !related.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(related) { item in
                            Button { open(item) } label: {
                                Label(item.title, systemImage: item.id.symbol)
                            }
                            .buttonStyle(.link)
                        }
                    }
                    .padding(.bottom, 12)
                }
            }

            if let next {
                Divider().padding(.top, 12).padding(.bottom, 16)
                HStack {
                    Spacer(minLength: 0)
                    Button { open(next) } label: {
                        HStack(spacing: 9) {
                            VStack(alignment: .trailing, spacing: 3) {
                                Text(tr("Далее")).font(.caption).foregroundStyle(.secondary)
                                Text(next.title).font(.callout.weight(.semibold))
                            }
                            Image(systemName: "chevron.right").font(.caption.weight(.semibold))
                                .accessibilityHidden(true)
                        }
                        .padding(.horizontal, 4)
                        .padding(.vertical, 3)
                    }
                    .buttonStyle(.bordered)
                }
            }
        }
        .textSelection(.enabled)
    }

    @ViewBuilder private func block(_ line: String, isFirst: Bool) -> some View {
        if line.hasPrefix("### ") {
            Text(String(line.dropFirst(4)))
                .font(.system(size: 18, weight: .semibold))
                .accessibilityAddTraits(.isHeader)
                .padding(.top, isFirst ? 0 : 10)
                .padding(.bottom, 9)
        } else if let period = line.firstIndex(of: "."), let number = Int(line[..<period]) {
            let step = formatted(String(line[line.index(after: period)...]).trimmingCharacters(in: .whitespaces))
            HStack(alignment: .top, spacing: 11) {
                Text(String(number))
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Color.primary)
                    .frame(width: 23, height: 23)
                    .background(Color.primary.opacity(0.065), in: .circle)
                prose(step)
                    .padding(.top, 2)
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(Text(verbatim: "\(number). \(String(step.characters))"))
            .padding(.bottom, 11)
        } else {
            prose(formatted(line))
                .foregroundStyle(Color.primary.opacity(isFirst ? 0.77 : 1))
                .padding(.bottom, 13)
        }
    }

    private func formatted(_ source: String) -> AttributedString {
        (try? AttributedString(markdown: source, options: .init(interpretedSyntax: .inlineOnlyPreservingWhitespace)))
            ?? AttributedString(source)
    }

    private func prose(_ text: AttributedString) -> some View {
        Text(text)
            .font(.system(size: 14))
            .lineSpacing(4)
            .fixedSize(horizontal: false, vertical: true)
    }
}
