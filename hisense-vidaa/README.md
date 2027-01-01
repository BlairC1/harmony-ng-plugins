# Hisense VIDAA TV Plugin

Controls Hisense TVs that run VIDAA (the TVs the VIDAA / RemoteNOW app controls) over the TV's
own MQTT broker: remote keys, inputs, apps, volume, discrete power, Wake-on-LAN. Local only.

## What it needs

**The VIDAA app's client certificate.** The TV's broker (TLS, port 36669) only takes clients
that show the certificate of Hisense's VIDAA app. It is Hisense's, so the plugin does not ship
it: paste your copy into the device settings. It is the same pair the Home Assistant
integrations based on [pyvidaa](https://pypi.org/project/pyvidaa/) use (`vidaa_client.pem` and
`vidaa_client.key`); see pyvidaa's README, "Obtaining the client certificate".

Both fields take the PEM text as it is. A one-line field drops the line breaks of a pasted
block; the plugin reads it without them. An encrypted key is not supported. The plugin keeps
both in its data folder (`/data/harmony/plugin-data/hisense-vidaa/`, readable by root only), so
a pairing can use them before the device is saved again.

**The Hub's clock.** The login is derived from the current time and the TV refuses a login more
than about a minute off. The Hub sets its clock by NTP after a start; pairing waits for it.

## Setup

1. Device Studio > Add Device > **Hisense VIDAA TV**. Enter the TV's address (give it a fixed
   address in your router), paste the **Client Certificate** and **Client Key**, and **save the
   device** before pairing.
2. Open the saved device, turn the TV on and press **Pair with TV**. The TV shows a 4-digit
   code: enter it.

A pairing request carries only the TV's address, so the plugin takes the certificate from the
saved device (the Hub's `devices.json`) or from the last command sent to it. Pairing in the Add
Device form before the first save fails with a TLS error: save first.

The plugin then holds the TV's access and refresh tokens (their lifetimes vary by firmware: 7
and 30 days, or an access token of 2 days on VIDAA U7) and renews them in their last 12 hours,
while the TV answers. A TV left unreachable for longer than the refresh
token needs pairing again. The TV's own key is pinned at pairing; pair again after a TV reset.

Older firmware (transport protocol below 3290) takes another login: pairing tries the current
one, then the two older ones. The oldest firmware, which has no dynamic login at all (fixed
`hisenseservice` login, before about 2019), is not supported.

## Commands

| Command | Action |
|---|---|
| `Up` `Down` `Left` `Right` (`DirectionUp`...) `Select` `Back` `Exit` `Home` `Menu` `Info` `Subtitle` `Input` (`KEY_INPUT`, the input list) `Channel List` (`KEY_CHLIST`, on the TV's tuner) `Guide` (`KEY_EPG`) `Teletext` (`KEY_TXT`) `Dash` (`KEY_CHANNELDOT`) `PVR` `TimeShift` | remote keys |
| `VolumeUp` `VolumeDown` `VolumeMute` `ChannelUp` `ChannelDown` `Play` `Pause` `Stop` `FastForward` `Rewind` `0`-`9` `Red` `Green` `Yellow` `Blue` | remote keys; arrows, volume, channels and seeking repeat while held |
| `KEY_<NAME>` | any VIDAA key name as written (`KEY_ZOOMIN`, `KEY_OK_LONG_PRESS`, ...) |
| `Audio Only` (`KEY_AUDIO`) | screen off, sound on (toggles; any key turns the screen back on). Not in the published key lists. |
| `Audio Only On` | screen off whatever its state: the wake key (`KEY_INFO`), 0.6 s, then `KEY_AUDIO`. For activities and buttons that should always end with the screen off |
| `Screen On` | the wake key (`KEY_INFO`): brings the screen back from audio only (on a lit screen it shows the info banner) |

The TV takes about a second to blank the screen after `KEY_AUDIO`, and drops a key sent in that time: the
screen then stays off when that key was meant to bring it back. So any key after `KEY_AUDIO` waits until
1.5 s have passed.
| `PowerOn` / `PowerOff` | `KEY_POWERON` / `KEY_POWEROFF` when the TV reports the other state (`gettvinfo`). Neither key toggles. 3 s later the TV is asked again: in the wrong state it gets the key once more, then the power key (for a TV that does not know the two). `PowerOn` sends Wake-on-LAN when the TV is off the network or does not answer |
| `PowerToggle` | the power key; Wake-on-LAN when the TV is off the network |
| `HDMI 1`-`HDMI 4`, `TV`, `AV` | switch input |
| `Input:<source id>` | any source id: the string ids current firmware lists (`HDMI3`, `AVS`), or the numbers older firmware takes (`3`-`6` for HDMI 1-4) |
| `Volume` | set the volume to the command's value (0-100; the command has `range` [0, 100]). With the sound on an amplifier (ARC) the TV only steps the amplifier's volume. |
| `app:<name or appId>` | an app from the TV's app list (name in any case, spaces ignored), else `netflix`, `youtube`, `prime`, `disney`, `tubi` |
| `Refresh Apps` | a command on the device for each input and installed app the TV lists (see below) |
| `mqtt:<service>/<action> [payload]` | any publish to `/remoteapp/tv/<service>/<client>/actions/<action>`, e.g. `mqtt:ui_service/changesource {"sourceid":"HDMI2"}` |
| `Connect` / `Disconnect` | open or close the session, nothing sent. Not default commands; add them by hand for troubleshooting. |
| `Diag` | the plugin's recent log lines (no tokens or keys) into its status file, read with `POST /api/plugins/pair` `{"id": "hisense-vidaa", "action": "status"}` |
| `WakeOnLan` | the magic packet only |

## Refresh Apps

`Refresh Apps` asks the TV for its inputs and installed apps and adds a command to the device for
each: `Input: <name the TV shows>` (`Input: Onkyo AVR` → `Input:HDMI3`) and `App: <name>`
(`App: Stan.` → `app:Stan.`). They go on no button or activity: put the ones you want where you
want them. Pressed again (after installing or removing apps, or renaming an input on the TV), it
updates them, and deletes the ones it added before that the TV no longer lists; commands you made
yourself are left alone. The TV has to be on.

The plugin saves the commands through the Hub's API on loopback (`POST /api/commands-batch` and
`/api/command-delete` on `127.0.0.1:8089`, admin without a token, also with authentication on).
It needs the `device_id` the Hub puts in each command (3.x firmware does).

## Power and Wake-on-LAN

With Wake on LAN or network standby turned on in the TV's network settings (the name and place
vary by model) the TV keeps its broker running for a while after it is turned off, and
`PowerOn` sends the power key. Later the TV leaves the network: `PowerOn` then sends Wake-on-LAN to
the MAC set in the device, or the one the plugin learned while the TV was on. A wired TV wakes
more reliably than one on Wi-Fi.

## State, and a lost pairing

A command the TV does not take is answered with `"ok": false` and the reason (`TV pairing lost: press
Pair with TV again`, or that the TV does not answer), so an activity step counts as failed. With
`"complete": "acked"` on the device's power steps the remote shows it too.

Set **State** of the device to **Plugin** and the plugin also tells the Hub whether the TV is on. A
TV that is on tells the plugin when it goes to standby; beyond that it is asked once a minute, and
one that is off is looked for every 25 s. Off the network counts as off. `available` is false only when the TV refuses the Hub's login or was never paired, and stays so
until a login works again. In Home Assistant the TV's power switch is then `unknown`: a
notification on that (for a few minutes, as it also happens while the Hub restarts) says when
to pair again. With this on, a `Disconnect` lasts only until the next look at the TV.

## Notes

- The plugin keeps one session open while the TV answers (an MQTT ping every 15 s when idle) and
  opens a new one on the next command after the TV went away. Each new session costs a TLS
  handshake with the client certificate, about a second on the Hub.
- Some firmware never answers `getvolume` or `gettvstate`: the plugin does not use them.
- Protocol from [pyvidaa](https://pypi.org/project/pyvidaa/) (MIT) and the probing of VIDAA U7
  firmware in [ha_vidaatv](https://github.com/BlairC1/ha_vidaatv).

## Tests

`test_hisense_vidaa.c` checks the login against values captured from the VIDAA app and the PEM
decoding; `test_fake_vidaa.py` runs the plugin against a fake TV (MQTT over mutual TLS: code
pairing, tokens and their refresh, keys and holds, power, inputs, apps, reconnects, a lost pairing). Both run in
`scripts/run_host_tests.sh`.
