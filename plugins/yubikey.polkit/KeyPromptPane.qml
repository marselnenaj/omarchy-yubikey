import QtQuick
import qs.Commons
import qs.Ui

Item {
  id: pane

  required property var strings
  required property bool active
  required property int squareSize
  required property int contentMargin
  required property color accent
  required property color foreground
  required property string fontFamily

  readonly property int glyphBox: Math.round(squareSize * 0.42)

  Column {
    anchors.centerIn: parent
    spacing: Style.space(10)

    Item {
      id: keyStage
      width: pane.glyphBox
      height: pane.glyphBox
      anchors.horizontalCenter: parent.horizontalCenter

      Rectangle {
        id: squareHalo
        anchors.centerIn: parent
        width: parent.width * 0.74
        height: width
        radius: width / 2
        color: pane.accent
        opacity: 0.10
        SequentialAnimation on opacity {
          running: pane.active && Style.duration(1600) > 0
          loops: Animation.Infinite
          NumberAnimation { to: 0.16; duration: Style.duration(1600); easing.type: Easing.InOutSine }
          NumberAnimation { to: 0.08; duration: Style.duration(1600); easing.type: Easing.InOutSine }
          onRunningChanged: if (!running) squareHalo.opacity = 0.10
        }
      }

      Rectangle {
        anchors.centerIn: parent
        width: parent.width * 0.92
        height: width
        radius: width / 2
        color: "transparent"
        border.width: Math.max(1, Style.space(1))
        border.color: pane.accent
        opacity: 0.35
      }

      OpticalGlyph {
        id: squareGlyph
        anchors.centerIn: parent
        width: Math.round(pane.glyphBox * 0.5)
        height: width
        text: "\udb80\udf06"
        color: pane.accent
        fontFamily: pane.fontFamily
        fontSize: Math.round(pane.glyphBox * 0.42)
      }
    }

    Text {
      textFormat: Text.PlainText
      anchors.horizontalCenter: parent.horizontalCenter
      text: pane.strings.t("Touch your security key")
      width: pane.squareSize - pane.contentMargin * 2
      wrapMode: Text.WordWrap
      horizontalAlignment: Text.AlignHCenter
      color: pane.foreground
      opacity: 0.92
      font.family: pane.fontFamily
      font.pixelSize: Style.font.heading
      font.weight: Font.DemiBold
    }

    Text {
      textFormat: Text.PlainText
      anchors.horizontalCenter: parent.horizontalCenter
      text: pane.strings.t("Password available if the security key fails")
      width: pane.squareSize - pane.contentMargin * 2
      wrapMode: Text.WordWrap
      horizontalAlignment: Text.AlignHCenter
      color: pane.foreground
      opacity: 0.42
      font.family: pane.fontFamily
      font.pixelSize: Style.font.bodySmall
    }
  }
}
