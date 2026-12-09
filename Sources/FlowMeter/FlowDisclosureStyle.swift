import SwiftUI

/// Makes the full header a button while leaving the revealed controls interactive.
struct FlowDisclosureStyle: DisclosureGroupStyle {
    var inset: CGFloat = 0

    func makeBody(configuration: Configuration) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Button {
                configuration.isExpanded.toggle()
            } label: {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Image(systemName: configuration.isExpanded ? "chevron.down" : "chevron.forward")
                        .font(.caption.weight(.semibold))
                        .frame(width: 12)
                        .accessibilityHidden(true)
                    configuration.label
                        .textSelection(.disabled)
                }
                .frame(maxWidth: .infinity, minHeight: inset == 0 ? 24 : 16, alignment: .leading)
                .padding(inset)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityValue(configuration.isExpanded ? tr("Развёрнуто") : tr("Свёрнуто"))

            if configuration.isExpanded {
                configuration.content
                    .padding(.leading, inset + 18)
                    .padding(.trailing, inset)
                    .padding(.bottom, inset)
            }
        }
    }
}
