import Foundation
import Observation
import os

extension Bundle {
    // SwiftPM's development accessor also embeds an absolute build directory.
    static var flowResources: Bundle {
        #if FLOW_PACKAGED_APP
        guard let url = Bundle.main.url(forResource: "FlowMeter_FlowMeter", withExtension: "bundle"),
              let resources = Bundle(url: url) else { return .main }
        return resources
        #else
        return .module
        #endif
    }
}

enum FlowLanguage: String, CaseIterable, Sendable {
    case russian = "ru"
    case english = "en"

    static let defaultsKey = "appearance.language"

    var title: String { self == .russian ? "Русский" : "English" }
    var locale: Locale { Locale(identifier: self == .russian ? "ru_RU" : "en_US") }
}

@Observable
final class FlowLocalization: Sendable {
    static let shared = FlowLocalization()

    @ObservationIgnored private let selection = OSAllocatedUnfairLock(
        initialState: UserDefaults.standard.string(forKey: FlowLanguage.defaultsKey).flatMap(FlowLanguage.init(rawValue:)) ?? .russian
    )

    private static let english = Bundle.flowResources.url(forResource: "en", withExtension: "lproj")
        .flatMap { Bundle(url: $0) }

    var language: FlowLanguage {
        get {
            access(keyPath: \.language)
            return selection.withLock { $0 }
        }
        set {
            withMutation(keyPath: \.language) { selection.withLock { $0 = newValue } }
        }
    }

    func text(_ key: String) -> String {
        guard language == .english else { return key }
        return Self.english?.localizedString(forKey: key, value: key, table: nil) ?? key
    }
}

struct FlowPhrase: ExpressibleByStringInterpolation {
    struct StringInterpolation: StringInterpolationProtocol {
        var format = ""
        var arguments: [String] = []

        init(literalCapacity: Int, interpolationCount: Int) {
            format.reserveCapacity(literalCapacity)
            arguments.reserveCapacity(interpolationCount)
        }

        mutating func appendLiteral(_ text: String) {
            format += text.replacingOccurrences(of: "%", with: "%%")
        }

        mutating func appendInterpolation<T>(_ value: T) {
            format += "%@"
            arguments.append(String(describing: value))
        }
    }

    let format: String
    let arguments: [String]

    init(stringLiteral value: String) {
        format = value
        arguments = []
    }

    init(stringInterpolation: StringInterpolation) {
        format = stringInterpolation.format
        arguments = stringInterpolation.arguments
    }
}

func tr(_ phrase: FlowPhrase) -> String {
    let format = FlowLocalization.shared.text(phrase.format)
    guard !phrase.arguments.isEmpty else { return format }
    return String(format: format, arguments: phrase.arguments)
}

func tr(verbatim key: String) -> String { FlowLocalization.shared.text(key) }
