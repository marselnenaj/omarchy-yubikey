import QtQuick
import Quickshell
import qs.Ui

BarWidget {
  id: root
  moduleName: "yubikey.setup"

  implicitWidth: root.vertical ? root.barSize : button.implicitWidth
  implicitHeight: root.vertical ? button.implicitHeight : root.barSize

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: "󰌆"
    tooltipText: "Omarchy YubiKey"
    onPressed: function(mouseButton) {
      if (mouseButton !== Qt.LeftButton) return
      if (root.bar && root.bar.shell && typeof root.bar.shell.summon === "function")
        root.bar.shell.summon("yubikey.setup", "{}")
      else
        Quickshell.execDetached(["omarchy-shell", "shell", "summon", "yubikey.setup", "{}"])
    }
  }
}
