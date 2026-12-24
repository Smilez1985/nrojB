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

- [ ] **More of nmap's safe scripts**
      `nsecheck.py` runs an explicit script list and parses the XML: on port 22
      `ssh2-enum-algos` + `ssh-auth-methods`, on the first open web port per
      host `http-methods`, on the first open TLS port `ssl-enum-ciphers`,
      on reachable SMB hosts `smb2-security-mode` and `smb2-capabilities`
      (dialect cross-check with our negotiate); missing nmap or a missing
      script is a named finding. Next step: `dns-zone-transfer` and
      `recursion`, always `safe` only, wording ours.

- [ ] **SMB Multichannel state (CVE-2026-126983)**
      The signing algorithms and the encryption offer are measured now (3.1.1
      negotiate context). What does not show there is whether Multichannel is
      on — and the flaw needs it. The negotiate answer's capability bit is an
      offer, not proof: Samba 4.20.6 leaves it out with a single interface
      (measured 24.12.2026). Next step: decide whether a guest session
      (smbclient, allowed, list only) may query the interface list — without
      it the notice stays "signing offers only AES-GMAC" and says what it
      cannot see.

- [ ] **Small tools for what we cannot measure ourselves**
      In use: `delv` (dnscheck, where the two DNSSEC probes disagree),
      `smbclient` (smbguest, guest login; allowed by the owner 19.12.2026, list
      only) and `snmpget` (snmpcheck, one read with the default community
      `public`, sysDescr/sysName). MQTT is asked directly by `mqttcheck.py`.
      Still open: `ssh-audit` as a second opinion on SSH algorithms, `arp-scan`
      (inventory without ICMP). Next step: `arp-scan` for an inventory that
      does not depend on ICMP.

- [ ] **Close the gap on the device, not describe it**
      `uuo` says a run was fine while a daemon keeps the old library in memory.
      `needrestart -b` names those daemons, `debsecan` maps installed packages to
      open CVEs from the Debian tracker, `lynis` audits the host. Next step: a
      `uuo` module that runs `needrestart -b` after the update and fails when a
      service still runs old code.

## Later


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

