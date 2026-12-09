import AppKit

enum PanelPlacement {
    static func workspaceFrame(_ saved: CGRect, on visible: CGRect) -> CGRect {
        let width = min(saved.width, visible.width)
        let height = min(saved.height, visible.height)
        let left = min(max(saved.minX, visible.minX), visible.maxX - width)
        let top = min(max(saved.maxY, visible.minY + height), visible.maxY)
        return CGRect(x: left, y: top - height, width: width, height: height)
    }

    // All coordinates here are AppKit screen points, including on Retina displays.
    static func frame(visible: CGRect, menuBottom: CGFloat, anchorX: CGFloat,
                      preferred: CGSize) -> CGRect {
        let margin: CGFloat = 6
        let left = visible.minX + margin
        let right = visible.maxX - margin
        let bottom = visible.minY + margin
        let top = min(visible.maxY, menuBottom) - margin
        let width = min(preferred.width, max(1, right - left))
        let height = min(preferred.height, max(1, top - bottom))
        let x = min(max(anchorX - width / 2, left), right - width)
        return CGRect(x: x.rounded(.down), y: (top - height).rounded(.down), width: width, height: height)
    }
}
