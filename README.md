<div align="center">

<img src="icon.png" width="96" alt="Honeypot">

# Honeypot

**Catches intruders inside your network, from a CardputerZero.**

[![License: MIT](https://img.shields.io/badge/License-MIT-7bb661.svg)](LICENSE)
![Platform](https://img.shields.io/badge/CardputerZero-Gh0st%20OS-1f2430)
![SDK](https://img.shields.io/badge/SDK-v1-1f2430)

<img src="docs/home.png" width="480" alt="The radar: one suspicious device">

</div>

Is something inside your network compromised? Honeypot sits behind your
router and poses as weak devices. Nobody at home has a reason to log in to
them, so whoever does is worth a look. It names the device, logs what it
did and tells you, on the screen and by Telegram.

Use it only on a network you own or may test.

## What it catches

- **Logins** to 17 decoys: SSH, Telnet, FTP, file sharing, remote desktop,
  VNC, two web logins, MySQL, PostgreSQL, SQL Server, MongoDB, Redis,
  Elasticsearch, Memcached, MQTT and Docker.
- **Port scans**, also the silent kind (`nmap -sS`).
- **Network sweeps:** one device asking for many addresses.
- **A router impostor:** another device that claims your router's address.

A connection alone is only logged. A login try, a scan or a known attack alerts
you. **Trust** silences one you know, such as your own scanner.

<div align="center">
<img src="docs/attacker.png" width="300" alt="Everything one device did">&nbsp;
<img src="docs/log.png" width="300" alt="The log of attacks">
</div>

## A name worth attacking

In **Settings**, type a **Fake name**, such as `NAS-BACKUP` or `FINANCE-DB`.
It shows in network discovery and at every decoy. **Fake name in router**
tells it to your router too. Your device's real name never changes. Under
**Fake services**, pick a home server, a database server, a router or
camera, all of them, or your own mix.

SSH and Telnet let an intruder in after a few tries, to a fake shell that
logs each command. Nothing they send is ever run, and no link they give is
ever fetched. The files and databases inside are made up.

## Install

Runs on a CardputerZero. Gh0st OS is recommended for the best performance.
Take the `.deb` from the releases page, or build it:

```sh
cargo build --release --target aarch64-unknown-linux-musl && ./build-deb.sh
scp cardputer-honeypot_*_arm64.deb <user>@<device>:
ssh -t <user>@<device> sudo apt install ./cardputer-honeypot_*_arm64.deb
```

Open Honeypot and press **Enter** to start, **Stop** to end. It keeps
watching behind other apps and in the dark. Closing it stops it.

A dot on the radar is a device that came by: the closer to the middle, the
more recent its visit. Suspects are red. The bars below are the last 24
hours.

**Log** lists every device that came by. Open one for its events, and
an event for its details: the time, the service, the sender's address and
port, what was typed, the web request with its headers, how long it stayed
and the bytes each way. **Info** says who the device is. **Export** saves it
all as a text file, and **Clear** empties the log. With a bot, **Send**
sends it to your Telegram.

## Telegram

1. Send `/newbot` to [@BotFather](https://t.me/BotFather) and copy the token.
2. In **Settings**, **Telegram alerts**, scan the QR code and paste the token on
   the page that opens. Or press **Type it**.
3. Scan the second code and press **Start** in your bot.

The page works once, on your own Wi-Fi, and scrambles the token with a key
that only the QR code holds. The token is kept in your keyring. Alerts
leave out the passwords that were tried.

## Your own SSH

Your SSH works as normal, and then there is no SSH decoy. With **Fake
SSH** in the app's settings, it stops while the honeypot runs and comes back
when you stop or close it. Gh0st OS asks for your password. If
the app crashes, turn SSH on in the device's Settings or restart it.

## Limits

- Some routers hide other devices' traffic from each other. A sweep may
  then go unseen. A scan or a visit that reaches this device is caught.
- MySQL, MongoDB, file sharing and VNC send passwords scrambled, so the log
  has the name and the scrambled form. Remote desktop gives a name at most.
- **Wi-Fi off in the dark**, in the device's Settings, would blind it. The app warns you.
- The log stops at 20 MB. The oldest goes first.

## How it works

One process, one event loop, no threads. A small helper service, not root,
binds the low ports and opens a capture that only sees connection attempts
and ARP. It starts when the app asks and exits at once. The SSH decoy is
[sunset](https://github.com/mkj/sunset), with one change
(`vendor/sunset/README.honeypot.md`).

```sh
cargo test                      # every decoy, hostile input, the whole app
cargo run --example mockups     # every screen, into mockups/
cargo run --example serve       # every decoy on this machine, port + 10000
```

## Licence

MIT. The SDK and the crates have their own: `gh0st-app-NOTICES.txt`,
`NOTICES.txt`.
