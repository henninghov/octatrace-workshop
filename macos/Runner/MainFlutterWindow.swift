import Cocoa
import FlutterMacOS

class MainFlutterWindow: NSWindow {
  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    var windowFrame = NSRect(origin: frame.origin, size: NSSize(width: 1120, height: 820))
    minSize = NSSize(width: 800, height: 600)
    if let visibleFrame = (screen ?? NSScreen.main)?.visibleFrame {
      minSize = NSSize(
        width: min(minSize.width, visibleFrame.width),
        height: min(minSize.height, visibleFrame.height)
      )
      let width = max(minSize.width, (visibleFrame.width * 2 / 3).rounded(.down))
      windowFrame = NSRect(
        x: visibleFrame.midX - width / 2,
        y: visibleFrame.minY,
        width: width,
        height: visibleFrame.height
      )
    }
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)

    super.awakeFromNib()
  }
}
