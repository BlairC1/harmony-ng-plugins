# Onkyo / Integra / Pioneer receiver

Controls Onkyo, Integra and Pioneer (2016 and later) AV receivers over eISCP, the receivers'
network protocol (TCP port 60128).

The `onkyo-eiscp` device template does the same with the Hub's built-in TCP transport. Use this
plugin instead when held keys matter: the Hub sends a TCP command once per press, so holding
Volume Up on the remote raises the volume by one step. With the plugin, **volume, subwoofer and
centre levels, tuning and the menu arrows repeat while the key is held** (one step on the press,
then one for each hold the remote sends, every 300 ms). Everything else acts once per press: a
held Power, input or listening-mode key does not cycle.

## Setup

1. On the receiver, turn on **Network Standby** (Setup > Hardware > Power Management), so it
   answers on the network while off and can be powered on.
2. Install the plugin, add a device of type **Onkyo / Integra / Pioneer receiver**, enter the
   receiver's IP address and press **Check**: "Receiver found" when it answers on port 60128.
3. An existing combined device (from the template) can switch to the plugin: list `plugin` as
   its first transport, set the plugin to `onkyo-avr` with the receiver's address, and move the
   commands to the `plugin` transport with the same names. The command names are the template's.

## Commands

| Command | ISCP |
|---|---|
| `PowerOn`, `PowerOff` | `PWR01`, `PWR00` |
| `VolumeUp`, `VolumeDown` (repeat when held) | `MVLUP`, `MVLDOWN` |
| `Volume` with a value | `MVL<hex>`: the receiver's own step (on 0.5 dB models the display shows half of it) |
| `MuteToggle`, `MuteOn`, `MuteOff` | `AMTTG`, `AMT01`, `AMT00` |
| `InputBluRay`, `InputStrmBox`, `InputGame`, `InputTV`, `InputPC`, `InputNetwork`, `InputBluetooth`, ... | `SLI10`, `SLI11`, `SLI02`, `SLI12`, `SLI05`, `SLI2B`, `SLI2E`, ... |
| `ModeStereo`, `ModeDirect`, `ModeMovie/Tv`, `ModeMusic`, `ModeGame`, `ModeDolbySurround`, `ModeNext`, ... | `LMD00`, `LMD01`, `LMDMOVIE`, `LMDMUSIC`, `LMDGAME`, `LMD80`, `LMDUP`, ... |
| `Setup`, `QuickMenu`, `Home`, `DirectionUp`/`Down`/`Left`/`Right` (repeat), `OK`, `Return` | `OSDMENU`, `OSDQUICK`, `OSDHOME`, `OSDUP`..., `OSDENTER`, `OSDEXIT` |
| `SubwooferUp`/`Down`, `CenterUp`/`Down`, `TuneUp`/`Down` (repeat) | `SWLUP`, `CTLUP`, `TUNUP`, ... |
| `Play`, `Pause`, `PlayPause`, `Stop`, `NextTrack`, `PreviousTrack`, `PresetNext`, `PresetPrev` | `NTC...`, `PRSUP`, `PRSDOWN` |
| `DiracSlot1`, `DiracSlot2`, `DiracSlot3`, `DiracOff` | `DSSC01`..`DSSC03`, `DSSC00` |
| `iscp:<command>` | any other ISCP command as written, e.g. `iscp:SLI2B`, `iscp:PMB01` |

The full list is in `manifest.json` and in `s_cmds` in `onkyo_avr.c`.

## How it works

One TCP connection, opened on the first command and then kept open, as Home Assistant's Onkyo
integration does. Onkyo's network module accepts only a few clients, and opening a new connection
for every burst of key presses (as a TCP device does, and this plugin did before 1.1.0) left a
TX-RZ30's network part hung, with "Please wait" in the Setup menu, until the receiver was unplugged.
When the receiver drops the connection, a new one carries the next command; TCP keepalive notices
a receiver that disappeared without closing it. What the receiver sends back is read and dropped.
