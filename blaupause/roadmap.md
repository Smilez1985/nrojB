# Roadmap

Work items only, in thematic sections by priority. No priority tiers: a section
says *why* something stands where it stands, a `P1` does not.

Nothing here is ticked off. Finished work goes to `changelog.md` — a roadmap
full of `[x]` claims "nothing open" after a year and is wrong.

## Blocking — nothing counts as done before this

- [ ] **Second install without hand work**
      The first run needed four manual steps (GPIO packages, PATH, wireless
      tools, the Python 3.13 modules). All of them are in the installer now, but
      nobody has proven that a fresh card runs through without touching it.
      Next step: flash a second card, run the installer, compare.

## Core — open

- [ ] **Assess what nmap only lists**
      Twelve hosts answer on :80, five on :443, two on :445, four on :53 - and none
      of them is assessed. The scanner knows versions, not configurations.
      Order by what this network actually has:
      1. **SMB beyond signing**: signing and SMBv1 acceptance are measured
         (two negotiates, see design 9b). Missing: guest access. That needs a
         session setup with a tree connect - `smbclient` or nmap's
         `smb-enum-shares`, intrusive class; decide with the owner first.
      2. **Discovery beyond nmap**: mDNS/SSDP (Matter 5540, Home Assistant, MQTT,
         Ollama 11434, Docker 2375) - services nmap never sees without a port list.
      3. **SSH hardening** (5 hosts): KEX/MAC algorithms and strict-kex, separate
         from the version. Terrapin and regreSSHion showed both matter.
      Every check stays non-invasive: handshake, header, negotiation. No login, no
      exploit, no write.

- [ ] **nmap's safe scripts for the protocols we do not speak ourselves**
      The device carries 610 scripts and we call none of them. First two:
      `smb2-capabilities` (SMB1, guest access - the two SMB items above) and
      `ssh2-enum-algos` (SSH hardening). Next step: one `nsecheck.py` that runs
      nmap with an explicit script list, parses the XML, and hands rows to
      `checker.py`; only the `safe` category, and a missing script is said out
      loud instead of skipped.

- [ ] **Small tools for what we cannot measure ourselves**
      `delv` now gives the second opinion in `dnscheck` where the two DNSSEC
      probes disagree, and a missing tool is named in the finding. Still open:
      `ssh-audit`, `avahi-utils` (mDNS), `snmp` (port 161 is open and unlooked),
      `mosquitto-clients`, `arp-scan`, `smbclient` for guest access (intrusive,
      needs the owner's yes first). Next step: `dnscheck` reports through `delv`
      on the device and `ssh-audit` checks the SSH servers.

- [ ] **Close the gap on the device, not describe it**
      `uuo` says a run was fine while a daemon keeps the old library in memory.
      `needrestart -b` names those daemons, `debsecan` maps installed packages to
      open CVEs from the Debian tracker, `lynis` audits the host. Next step: a
      `uuo` module that runs `needrestart -b` after the update and fails when a
      service still runs old code.

- [ ] **A found Ollama as a finding on the findings page**
      Discovery works and reports in its own JSON, but an open Ollama is not yet
      listed next to the other findings - it belongs there, it is a finding like
      any other.

- [ ] **The AI layer against a real model**
      Built and tested against a local stand-in; the request shape, both dialects
      and the refusal to decide are covered. Missing: one run against a real
      endpoint (Ollama or a hosted API) to judge whether the sentence is any good.
      Next step: point `ai_basis` at an Ollama in the network and read ten
      explanations.

## Later

- [ ] **Update check in the operations repo**
      The device should report whether it is behind `upstream/main`, and the
      interface should show it. Applying an update stays an explicit step.


- [ ] **Change the login from the web interface**
      Today the password is set on the device. It should be settable where it is
      used, without gaining a second source of truth for the config.

- [ ] **Remote access over Tailscale**
      Only after the login is verified. An unauthenticated `/reboot` behind a
      tailnet is worse than one on the local network.

## Known limitations

- **The clock comes from the network.** The Zero 2 W has no RTC. Without NTP the
  device runs on whatever date it last saw.
- **One panel type is verified:** `epd2in13b_V4`. Other drivers keep the old
  single-plane path, which has not been tested here.
- **Every frame is a full refresh.** A three-colour panel has no partial update,
  so the display visibly redraws; the interval is a setting.
- **Telnet and FTP are museum pieces.** Both work, both are almost never exposed
  in a home network, so the actions mostly report failure.
- **The first run counts everything as new.** With no predecessor there is
  nothing to compare; the change count of run one is simply every finding.
- **A lockout still sleeps all threads of that target.** Other hosts keep
  working now, but the target itself is idle until the pause expires.
- **The scanner only looks at ports it saw.** A service that opens later is
  missed until the next full scan.

## Open ends, named

- **The reaction layer has one rule.** `reaction.py` turns a finding into a
  proposal only for `checker:smb` with "no signing at all"; everything else is
  still a hint. Each new check (DNS recursion, SMB1, guest access) brings its
  own rule - and each one needs its six fields, not a template.

- **The changelog stops at 0.1.1 (2026-12-01).** Every fix since then lives in
  its commit message only: the usb0 loop, the scan announcement once a minute,
  the bounded port threads. Next step: cut the next version and name them in
  `changelog.md` - one line each, what changes for the user.
