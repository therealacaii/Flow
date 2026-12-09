import AppKit

// Draw at the destination resolution so the small Finder variants stay crisp.
func drawIcon(pixels: Int, at url: URL) throws {
    let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
                                  bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
                                  isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    let context = NSGraphicsContext(bitmapImageRep: bitmap)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = context
    let canvas = context.cgContext
    let scale = CGFloat(pixels) / 1024
    canvas.scaleBy(x: scale, y: scale)

    let tile = NSBezierPath(roundedRect: NSRect(x: 86, y: 92, width: 852, height: 852),
                            xRadius: 192, yRadius: 192)
    canvas.saveGState()
    canvas.setShadow(offset: CGSize(width: 0, height: -15), blur: 24,
                     color: NSColor.black.withAlphaComponent(0.25).cgColor)
    NSColor.black.setFill()
    tile.fill()
    canvas.restoreGState()
    tile.addClip()

    let colors = [NSColor(srgbRed: 0.045, green: 0.095, blue: 0.24, alpha: 1),
                  NSColor(srgbRed: 0.085, green: 0.35, blue: 0.60, alpha: 1),
                  NSColor(srgbRed: 0.14, green: 0.69, blue: 0.76, alpha: 1)]
    NSGradient(colors: colors)!.draw(in: tile, angle: 62)
    NSColor.white.withAlphaComponent(0.22).setStroke()
    tile.lineWidth = 6
    tile.stroke()

    // Two opposing streams, each with a soft turn and an open arrowhead.
    let down = NSBezierPath()
    down.move(to: NSPoint(x: 648, y: 752))
    down.line(to: NSPoint(x: 514, y: 752))
    down.curve(to: NSPoint(x: 376, y: 614),
               controlPoint1: NSPoint(x: 438, y: 752), controlPoint2: NSPoint(x: 376, y: 690))
    down.line(to: NSPoint(x: 376, y: 405))
    down.move(to: NSPoint(x: 277, y: 504))
    down.line(to: NSPoint(x: 376, y: 405))
    down.line(to: NSPoint(x: 475, y: 504))
    let up = down.copy() as! NSBezierPath
    var flip = AffineTransform.identity
    flip.translate(x: 1024, y: 1032)
    flip.rotate(byDegrees: 180)
    up.transform(using: flip)
    for (path, ink) in [(down, NSColor.white), (up, NSColor(srgbRed: 0.55, green: 0.96, blue: 0.95, alpha: 1))] {
        canvas.saveGState()
        canvas.setShadow(offset: CGSize(width: 0, height: -5), blur: 8,
                         color: NSColor.black.withAlphaComponent(0.22).cgColor)
        path.lineWidth = 51
        path.lineJoinStyle = .round
        path.lineCapStyle = .round
        ink.setStroke()
        path.stroke()
        canvas.restoreGState()
    }

    NSGraphicsContext.restoreGraphicsState()
    try bitmap.representation(using: .png, properties: [:])!.write(to: url)
}

let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
for size in [16, 32, 128, 256, 512] {
    for factor in [1, 2] {
        let suffix = factor == 1 ? "" : "@2x"
        let file = directory.appendingPathComponent("icon_\(size)x\(size)\(suffix).png")
        try drawIcon(pixels: size * factor, at: file)
    }
}
