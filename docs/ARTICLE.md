# Build a Growler: a reactive, self-defending OPNsense firewall

Nov 19, 2026 · updated Dec 20, 2026 (v2.0.0, ARTEX-hardened)

The EA-18G Growler doesn't go looking for a fight. It loiters. It listens for an enemy radar to switch on, and the instant one does, it denies that radar: jamming it, pinpointing it, and cueing whatever comes next. It turns the attacker's own act of reaching out into the thing that gives them away.

Your firewall logs scroll past thousands of those "radar switch-on" moments every day: the port scans, the SSH brute-force, the bots rattling `/wp-admin`. Most setups just block and move on. But what if your OPNsense box behaved more like a Growler, loitering, detecting the lock, denying the source, proving who it was, and handing that intel to everyone else running the same gear? It turns out you can build exactly that, out of parts OPNsense already has, in an afternoon.

**Why now.** AI attack agents have changed the clock. An FBI FLASH alert reported ARTEX intrusions reaching privileged access in under 3 hours ([eSecurity Planet](https://www.esecurityplanet.com/news/news-fbi-artex-ai-hacking-tool/)). CrowdStrike measured a 91x rise in AI-assisted intrusions between July and November 2026 ([CrowdStrike](https://www.crowdstrike.com/en-us/blog/rise-of-artex-how-security-leaders-must-respond/)), and Microsoft saw one campaign peak at 2,900 failed sign-ins a minute ([Microsoft](https://microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse)). The FBI's advice is that core containment may need to run automatically ([Dark Reading](https://darkreading.com/identity-access-management-security/fbi-artex-human-speed-containment-measures)). A human watching a dashboard can't answer a machine that never sleeps; a firewall that answers back can.

## First, the part everyone asks about

No, this is not "hacking back." A Growler doesn't fly to the enemy's airfield and blow it up, and neither should you. Reaching out to break into the machine that attacked you is illegal for a private party under laws like the U.S. Computer Fraud and Abuse Act, and it's a bad idea anyway: attackers almost always come through some hijacked third party, so you'd be hitting an innocent victim and creating your own liability.

The lawful, genuinely effective version keeps everything on *your* side of the wire: detect, deny, attribute, share. Deny them at your edge. Trap them in a tarpit so they waste time on you instead of your neighbor. Prove who they were with real evidence. Share the indicator so the whole community degrades them. That's the version that works, and it's the one we're building.

## The recipe

Four stages, in a loop, each mapped to something OPNsense already runs:

1. **Detect.** Suricata, OPNsense's built-in IDS/IPS, watches your real WAN traffic for exploit signatures. In parallel, a small decoy host runs a tarpit on the ports bots love (port 22, with your real SSH moved elsewhere). Suricata is the receiver; the decoy is a radiating lure.
2. **Deny.** The native CrowdSec plugin bans hostile IPs at the firewall and taps a global, community-sourced blocklist. A tiny script turns every decoy hit into a ban too, and the tarpit holds the attacker's connection open for hours so they waste their time on you.
3. **Attribute.** Suricata's packet capture and structured JSON, plus flow logs and geolocation, give you time-stamped evidence of who hit you and from where, shipped off-box so it survives even if the firewall is compromised.
4. **Share.** CrowdSec reports the attacker to the community blocklist and consumes everyone else's, so you pre-emptively drop IPs that attacked someone else first. That's the datalink: one firewall's detection becomes the whole fleet's defense.

The glue is a single dependency-free Python daemon. It reads the decoy, Suricata, firewall, login and web logs, scores the evidence for each source, and loads the bans straight into a native OPNsense alias within about a second, cutting the attacker's open connections as it does. **No custom GUI plugin anywhere**, which matters more than it sounds like; read on.

**Built for the AI-agent era.** Version 2.0 was hardened against ARTEX, the open-source framework that lets LLM agents run reconnaissance, password spraying and exploitation in parallel, rotating addresses and retrying when blocked. GrowlerGrid answers each of those moves:
- every source is scored on its behavior, not on a signature;
- an attacker who waits out a ban comes back to a longer one;
- rotating through a subnet earns the whole /24 or /48 a ban;
- a slow spray spread across many addresses is caught and all of its sources are banned.

All of this is tested in an adaptive attack simulation where every agent was caught and blocked, typically within seconds, and no legitimate client was banned.

## Why the decoy and the no-plugin design matter

Two things make this more than "just install CrowdSec."

**The decoy gives you near-perfect precision.** No real user has a reason to connect to a decoy, so anyone who does is almost certainly hostile. That means you can ban on a single touch, instantly and safely, with none of the false-positive agonizing that makes people run IDS in alert-only mode forever. It also catches brand-new scans that match no signature yet: the attacker reveals themselves simply by knocking.

**No custom plugin means it won't become a chore.** The core is one small script with no dependencies, a ban table that decays on its own, and a decision log that is a fixed-size ring: it trims itself and never needs rotating or flushing. There's no compiled GUI plugin to break every time OPNsense updates. Rules auto-update, bans expire on their own, and reassigned IPs clear themselves. You set it up once and it quietly keeps working. For a home lab or a small network with no full-time admin, that "fit and forget" property is the whole point.

## Try it

Getting started is roughly this: back up your config, turn on Suricata in alert-only mode and watch for a few days, install the CrowdSec plugin, stand up a small isolated decoy host running a tarpit like endlessh-go, run the GrowlerGrid installer, and add one alias and two floating rules. The full build, with every click and the expected result of each step, is in `docs/INSTALL-OPNSENSE.md`. The collector ships with its own test suite, a safety simulation and an ARTEX attack simulation, so you can check it yourself before you trust it.

Be honest about the limits. This is a strong layer, not a silver bullet. It will not stop a determined, targeted adversary on its own, it does not replace patching and good hygiene, and a source IP proves the proximate machine, not the human behind it. What it does do is make your firewall a far more expensive and far less rewarding target, automatically.

## Take it, break it, improve it

This is a community recipe, not a product. There is nothing to buy and nothing to license. If you run it, the most useful thing you can do is report back: run the hardware acceptance checklist on your box and say what broke, write parsers for more log sources, or share your Suricata tuning. If it keeps one more home lab or small network from getting brute-forced into the ground, it has done its job. Take it, break it, improve it, and pass it on.
