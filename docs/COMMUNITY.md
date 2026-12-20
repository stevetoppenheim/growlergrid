# GrowlerGrid: a free reactive-defense recipe for the OPNsense community

Nov 19, 2026 · updated Dec 20, 2026 (v2.0.0, ARTEX-hardened)

GrowlerGrid is a free, open recipe that turns an OPNsense firewall into a reactive sensor-and-shooter: it waits, detects an attack, denies the source at the edge, logs it with evidence, and shares the intel to a global blocklist. The name comes from the EA-18G Growler, which loiters, catches an emitter the moment it lights up, and denies it. But here the "weapon" is lawful denial and cost-imposition, never hacking back. It's built entirely from native OPNsense features plus one tiny, dependency-free script. **No paid product, no custom GUI plugin to rot on upgrades, and effectively no maintenance.**

**Why now.** AI attack agents have changed the clock. An FBI FLASH alert reported ARTEX intrusions reaching privileged access in under 3 hours ([eSecurity Planet](https://www.esecurityplanet.com/news/news-fbi-artex-ai-hacking-tool/)). CrowdStrike measured a 91x rise in AI-assisted intrusions between July and November 2026 ([CrowdStrike](https://www.crowdstrike.com/en-us/blog/rise-of-artex-how-security-leaders-must-respond/)), and Microsoft saw one campaign peak at 2,900 failed sign-ins a minute ([Microsoft](https://microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse)). The FBI's advice is that core containment may need to run automatically ([Dark Reading](https://darkreading.com/identity-access-management-security/fbi-artex-human-speed-containment-measures)). A human watching a dashboard can't answer a machine that never sleeps; a firewall that answers back can.

## The idea, in plain terms

Four steps, in a loop: **detect** an attacker (on real traffic, or the instant they touch a decoy), **deny** them at the firewall and waste their time in a tarpit, **attribute** the attack with real evidence (packet capture, structured logs, geolocation), and **share** the attacker's identity to a community blocklist so everyone's firewall degrades them.

What it deliberately does **not** do is strike back at the attacker's own systems. That's hacking back, it's illegal for private parties in most places, and it usually just hits an innocent machine the attacker hijacked. The lawful, effective equivalent (deny, trap, prove, share) gets you everything you actually want: the attack stops, you keep the evidence, and the attacker pays a real cost. That's the whole philosophy.

## Why share a recipe when CrowdSec and Suricata already exist?

Because the value is in the *wiring*, and today everyone re-invents it by hand. GrowlerGrid ties the native pieces (Suricata, CrowdSec, an isolated decoy, and OPNsense's own pf aliases) into one coherent, documented loop, and adds what the stock parts don't give you cleanly:

- **High-confidence bans from the decoy.** Nothing legitimate has a reason to touch a decoy, so a touch can be banned instantly and safely, catching novel scans that trip no signature.
- **Defense against AI-driven attack frameworks like ARTEX (v2.0).**
  - Evidence-scored bans across firewall, login and web logs.
  - Longer bans for attackers who come back.
  - Subnet-level bans for address rotation, and detection of distributed password spraying.
  - Enforcement in about a second that also cuts the attacker's open connections.
  - Tested in an adaptive attack simulation: every agent caught and blocked, zero legitimate clients banned.
- **A self-maintaining core with no plugin to rot.** The one script has no dependencies, a ban table that decays on its own, and a log that caps itself. Nothing to rotate, flush, or prune, and nothing that breaks on an OPNsense upgrade because there's no compiled plugin to maintain.

It's additive, not competitive: if you already run CrowdSec, this slots a decoy and an attribution/evidence layer alongside it. The goal is a recipe anyone can follow in an afternoon, not another product.

## What you get, and what it costs you

**You get:** attacks detected and blocked at the edge automatically; relentless scanners stuck in a tarpit; clean, time-stamped evidence of who hit you and from where; and the collective defense of a global blocklist. **It costs you:** a modest OPNsense box (4 cores / 4 GB for inline IPS), one small isolated machine for the decoy, an afternoon to set up, and almost nothing thereafter. Rules auto-update, logs cap themselves, and bans decay on their own.

**What it is not:** it is not a hack-back tool, not a magic box against a determined targeted adversary, and not a replacement for patching and good hygiene. A source IP proves the proximate emitter, not the human behind it. It's a strong, honest layer, not a silver bullet, and it doesn't pretend to be.

## Get it, and make it better

The collector is a single stdlib-only Python file plus a daemon, shipped with its own test suite and a high-volume simulation. Run `python3 -m unittest -v`, `python3 simulate_artex.py` (the ARTEX barrage and its 17 release gates) and `python3 lifecycle_check.py` (the real daemon: start, enforce, stop, restart, recover) to see it hold before you trust it. The full step-by-step build, with the exact OPNsense clicks and the expected result of each step, is in `docs/INSTALL-OPNSENSE.md`.

This is for the community, not for sale. The most useful things you can contribute back: run the hardware acceptance checklist on your box and report what broke; write parsers for more log sources; tighten the decoy isolation; and share tuning for the Suricata suppress-list. If it keeps one more homelab or small network from being brute-forced into the ground, it's done its job. Take it, break it, improve it, pass it on.
