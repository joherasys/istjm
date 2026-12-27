# ISTJM

**Is a site blocked, not allowed in your country, or just down?** Type a site or IP address and this small
Windows app tells you, so you can stop retrying something that will never open.

| Answer | What it means |
|---|---|
| It works from here | The site is up and you can reach it. |
| Blocked by your internet provider | The site is up, but your provider's address lookup, or the connection on your provider, stops you. |
| Not allowed in your country or region | The site says so, or other providers in your country cannot open it either. |
| Blocked for you | It is up elsewhere, but there is no telling whether the provider or the site refuses you. |
| Poor connection to this site | Not blocked. Some connections get through and some are lost on the way. |
| Down for everyone | It fails in other countries too. |
| No such site / You are offline / Not sure | As they say. The reason is always shown. |

"Probably" in an answer means strong evidence, not proof. Each step is shown live. **Watch this site** rechecks
it every 5 minutes while the app is open or minimised, and Windows notifies you when the answer changes. Closing the
window closes the app; the list is kept for next time.

**Site to IP and back.** Type a web address and its IP address appears by itself, with who runs the server. Type an IP
address and the name behind it appears. One IP can hold thousands of sites, so the name may be the server's own or just
one of them, and some addresses have none. Many sites sit behind a service such as Cloudflare: the IP shown is then that service's.

## Install

Download `ISTJM-Setup-x.y.z.exe` from the Releases page and run it. It needs 64-bit Windows 10 (2004) or newer and no
administrator password. The installer is not signed, so Windows may warn about an unknown publisher.

## How it decides

1. Looks the name up with your DNS and opens the site as a browser would.
2. If that fails, looks the name up again over encrypted DNS and contacts the real server directly.
3. Checks whether only this site's name is being cut, and tries the connection repeatedly to tell a block from a poor route.
4. Asks [Globalping](https://globalping.io) testers in Europe, North America, Asia and, where there are any, on other
   providers in your own country.

## Limits

- Turn off any VPN first, or you will be testing the VPN's network.
- A router, office network or security program can also block a site, and looks much like a provider's block.
- Pages that show "not available in your country" only through scripts, as some video services do, look open.
- Only web and TCP connections over IPv4 are compared; not calls, games or other app traffic.
- Globalping allows 250 free tests an hour per internet address; one failed site uses about 6.

## What it sends out

The site's name or IP address goes to Cloudflare or Google (address lookup) and to Globalping, only when the site does
not open normally or answers with an error. Never the rest of a link you paste. ipinfo.io is asked for your provider's name and country, and who runs the server whose IP is shown; that
lookup starts when you stop typing. The
watch list stays on your computer. There are no accounts and no tracking.

## Build

Needs PowerShell 7, [llvm-mingw](https://github.com/mstorsjo/llvm-mingw/releases) (UCRT, x86_64) and, for the installer,
[Inno Setup 6](https://jrsoftware.org/isinfo.php).

    .\build.ps1 -Toolchain C:\path\to\llvm-mingw -Test -Installer

`src/engine.c` measures, `src/judge.c` decides (no networking, so it is fully tested), `src/main.c` is the window.
`build\cli.exe example.com` runs the same engine in a terminal.

## Licence

[MIT](LICENSE): use it, change it and share it, as long as you keep the copyright notice.
