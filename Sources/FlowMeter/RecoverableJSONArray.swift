/// A malformed element must not consume the next element or hide it from a read-only view.
struct RecoverableJSONArray<Element: Decodable>: Decodable {
    var values: [Element] = []
    var skippedEntries = false

    init(from decoder: Decoder) throws {
        var entries = try decoder.unkeyedContainer()
        while !entries.isAtEnd {
            let item = try entries.superDecoder()
            if let value = try? Element(from: item) { values.append(value) }
            else { skippedEntries = true }
        }
    }
}
