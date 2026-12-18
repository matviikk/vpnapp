#!/bin/bash
# sudo ./install.sh            поставить или обновить
# sudo ./install.sh uninstall  убрать всё, включая ярлыки
set -euo pipefail
[[ $(id -u) == 0 && -n ${SUDO_USER:-} ]] || { echo "Запусти через sudo."; exit 1; }
SRC=$(cd "$(dirname "$0")" && pwd)
DIR="/Library/Application Support/vpnapp"
LABEL=local.vpnapp.pf
PLIST=/Library/LaunchDaemons/$LABEL.plist
ANCHOR=com.apple/100.happonly
TOKEN=/var/run/vpnapp-pf.token
STATE=/var/run/vpnapp-pf.state
AGENT=local.vpnapp.watch          # сторож, работает от имени пользователя
AGENT_PLIST=/Library/LaunchAgents/$AGENT.plist
GUI="gui/$(id -u "$SUDO_USER")"
HOME_DIR=$(dscl . -read "/Users/$SUDO_USER" NFSHomeDirectory | awk '{print $2}')

if [[ ${1:-} == uninstall ]]; then
  launchctl bootout "$GUI/$AGENT" 2>/dev/null || true
  launchctl bootout "system/$LABEL" 2>/dev/null || true
  pfctl -a "$ANCHOR" -F rules 2>/dev/null || true
  if [[ -s $TOKEN ]]; then pfctl -X "$(cat "$TOKEN")" 2>/dev/null || true; fi
  rm -f "$PLIST" "$AGENT_PLIST" "$TOKEN" "$STATE" /var/log/vpnapp-pf.log "$HOME_DIR"/Library/Logs/vpnapp-{test,watch}.log
  if [[ -L /usr/local/bin/vpnapp ]]; then rm /usr/local/bin/vpnapp; fi
  rm -rf "$DIR"
  for a in "$HOME_DIR/Applications/"*" VPN.app"; do
    [[ $(plutil -extract CFBundleIdentifier raw -o - "$a/Contents/Info.plist" 2>/dev/null) == local.vpnapp.* ]] && rm -rf "$a"
  done
  if dscl . -read /Groups/happonly >/dev/null 2>&1; then dseditgroup -o delete happonly; fi
  echo "Убрал файрвол, команду и ярлыки. Открытые с них приложения перезапусти."
  exit 0
fi

# Собираем до любых изменений в системе.
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
cc -Wall -O2 -o "$TMP/launch" "$SRC/launch.c"

dscl . -read /Groups/happonly >/dev/null 2>&1 || dseditgroup -o create -r "vpnapp: сеть только через VPN" happonly
ok=
for _ in 1 2 3 4 5 6 7 8 9 10; do   # новую группу система видит не сразу
  if pfctl -nf "$SRC/pf.rules" 2>/dev/null; then ok=1; break; fi
  sleep 1
done
[[ $ok ]] || { echo "Правила файрвола не прошли проверку:"; pfctl -nf "$SRC/pf.rules"; exit 1; }

install -d -o root -g wheel -m 755 "$DIR"
install -o root -g wheel -m 644 "$SRC/pf.rules" "$DIR/pf.rules"
install -o root -g wheel -m 755 "$SRC/happonly-pf" "$DIR/happonly-pf"
install -o root -g wheel -m 755 "$SRC/vpnapp" "$DIR/vpnapp"
install -o root -g happonly -m 2755 "$TMP/launch" "$DIR/launch"
mkdir -p /usr/local/bin   # на чистом маке этой папки нет
ln -sfn "$DIR/vpnapp" /usr/local/bin/vpnapp

cat > "$PLIST" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>$DIR/happonly-pf</string></array>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>60</integer>
  <key>StandardErrorPath</key><string>/var/log/vpnapp-pf.log</string>
</dict></plist>
P
cat > "$AGENT_PLIST" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$AGENT</string>
  <key>ProgramArguments</key><array><string>$DIR/vpnapp</string><string>watch</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
</dict></plist>
P
chown root:wheel "$PLIST" "$AGENT_PLIST"; chmod 644 "$PLIST" "$AGENT_PLIST"

# Перезапуск службы с новым описанием. После bootout она выгружается не сразу, поэтому bootstrap повторяем.
reload() {  # домен, метка, plist
  launchctl bootout "$1/$2" 2>/dev/null || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if launchctl bootstrap "$1" "$3" 2>/dev/null; then return 0; fi
    sleep 1
  done
  return 1
}

# При обновлении новые правила встают на место старых разом: момента совсем без правил нет.
pfctl -a "$ANCHOR" -f "$DIR/pf.rules" 2>/dev/null || { echo "Правила файрвола не загрузились:"; pfctl -a "$ANCHOR" -f "$DIR/pf.rules"; exit 1; }
# Результат прежней версии стираем: иначе новый сторож прочитает его раньше первой проверки и зря поднимет тревогу.
launchctl bootout "system/$LABEL" 2>/dev/null || true
rm -f "$STATE"
reload system "$LABEL" "$PLIST" || { echo "Демон файрвола не загрузился. Смотри: launchctl bootstrap system $PLIST"; exit 1; }
reload "$GUI" "$AGENT" "$AGENT_PLIST" || echo "Сторож сейчас не запустился (нет входа в систему?). Он запустится при следующем входе."
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if sudo -u "$SUDO_USER" "$DIR/launch" --probe 2>/dev/null; then break; fi
  sleep 1
done
sleep 1   # сторожу нужно мгновение, чтобы запуститься
sudo -u "$SUDO_USER" "$DIR/vpnapp" status
