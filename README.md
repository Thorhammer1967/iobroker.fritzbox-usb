# ioBroker.fritzbox-usb

Stellt ein USB-Gerät am **FRITZ!Box USB-Fernanschluss** (AURA-Protokoll) als **lokalen TCP-Port** bereit.
Damit kann z. B. Zigbee2MQTT, Z-Wave JS UI oder deCONZ einen Zigbee/Z-Wave-Stick nutzen, der direkt an der FRITZ!Box hängt.

Hersteller: [AVM FRITZ!Box](https://avm.de/produkte/fritzbox/) — USB-Fernanschluss (AURA). Basierend auf [novag/ha-fritzbox-usb-bridge](https://github.com/novag/ha-fritzbox-usb-bridge) (MIT License, Copyright 2026 Hendrik / novag).

## Voraussetzungen

1. FRITZ!Box erreichbar (IP unter „FRITZ!Box IP-Adresse")
2. Im FRITZ!Box-Menü: **Heimnetz → USB-Geräte → USB-Fernanschluss** aktivieren und das Gerät unter **„Andere (z. B. Scanner)“** freigeben
3. ioBroker-Benutzer mit Rechten am FRITZ!Box (Benutzername + Passwort)

## Konfiguration

| Feld | Bedeutung |
|---|---|
| FRITZ!Box IP | z. B. `192.168.178.1` |
| Benutzername / Passwort | FRITZ!Box-Benutzer mit USB-Fernanschluss-Recht |
| Vendor-ID / Product-ID (hex) | z. B. `10c4` / `ea60` (Sonoff Zigbee 3.0) — im Gerätemanager oder `lsusb` ablesen |
| Seriennummer | optional, leer = erstes passenden Gerät |
| Lokaler TCP-Port | z. B. `9000` → in Zigbee2MQTT: `tcp://<iobroker-ip>:9000` |
| Baudrate | meist `115200` |

## Nutzung in Zigbee2MQTT

```yaml
serial:
  port: tcp://192.168.178.66:9000
```

## Lizenz

MIT — siehe [LICENSE](LICENSE). Protokoll-Implementierung based on novag/ha-fritzbox-usb-bridge.
