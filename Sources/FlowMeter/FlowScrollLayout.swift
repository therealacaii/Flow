import AppKit
import SwiftUI

@MainActor
enum FlowScrollLayout {
    static let gutter = NSScroller.scrollerWidth(for: .regular, scrollerStyle: .overlay) + 4
}

extension View {
    @MainActor
    func flowScrollGutter(existingInset: CGFloat = 0) -> some View {
        contentMargins(.trailing, max(0, FlowScrollLayout.gutter - existingInset), for: .scrollContent)
    }
}
