---
date: 2027-01-01T08:13:44+01:00
tags: ["wifi", "networking", "linux", "mikrotik", "dfs"]
categories: ["Networking"]
title: "Of Fireworks, WiFi, Radars and... WTFFFFF"
images: ["https://onikenaz.ovh/images/blog/wifi_dfs_linux/wifi_dfs_banner.png"]
description: "How I spent New Year's with an AP crashing my WiFi card, likely finding a bug in its firmware and learning about channels, DFS and how to read a crash"
toc: true
---

{{< image src="/images/blog/wifi_dfs_linux/wifi_dfs_banner.png" position="center" style="border-radius: 8px;" >}}

## Quick Summary

I'm writing this while thousands of lights simultaneously kiss the sky, these are the last moments of 2026, well, wait... no, by the time you are reading this it's already 2027, well, whatever. So, the thing is that last year (31.12.2026), I was deploying my homelab network composed of a number of different MikroTik devices. Everything seemed fine: routing, DHCP, firewall, internet access, WiFi... WiFi? Ja... it worked on my phone, but the moment I connected my laptop: BOOM. The connection started a loop of connect/disconnect that ended up with the wireless interface completely absent in Linux, as if it just disappeared.

Long story short: It seems that my AP selected and announced a combination of Channel Bandwidth + Extension Channel (5 GHz), which wasn't supported by my Intel AX200 network card. And likely due to a bug in the firmware, instead of failing it just ended up in a loop until it crashed, yikes.

I can't really confirm as of now if THAT'S the root cause of it, but most of it so far has been only learning, especially with all of this WiFi mumbo jumbo. I have barely played around with WiFi stuff, so ja... lots of new stuff for me! And much of it, to be honest, I found quite confusing, so ey! Nothing better than writing it down as a post, so that I can actually fully understand it, cool beginning of 2027!

But well, I need to first write down some of the stuff I've been learning, otherwise it is not possible to explain the issue at all!

Note: For learning much of the stuff here, I consulted a book I have here on my desk, "The Wireless Cookbook" by No Starch Press, and the usual google-fu. On top of this, yes, some AI, for fixing my horrible syntax and grammar, generating some images to ease the comprehension of some topics, better formatting of some stuff and for myself to actively verify if I understood something when writing it.
But beyond that, I wrote stuff by hand because it's fun and otherwise I wouldn't be learning anything ^^.

## Bandwidth

So first of all: bandwidth?

Well, firstly, bandwidth is the maximum capacity a wired or wireless link has to transmit data on a network over a period of time. It is NOT speed, BUT potential capacity. For example, it can be compared with the amount of water that can flow in a pipe of a specific diameter.

{{< image src="/images/blog/wifi_dfs_linux/bandwidth_pipe.png" position="center" style="border-radius: 8px;" >}}

## Channel Bandwidth

Then, what's a channel?

A channel is a smaller subsection of a given frequency range. The number of these channels (such as 36, 40 ... 128) indicates the specific center frequency at which a device operates.

{{< image src="/images/blog/wifi_dfs_linux/channels.png" position="center" style="border-radius: 8px;" >}}

Then, combined with the definition of bandwidth, we can deduce that the channel bandwidth is how wide (in MHz: 20, 40, 80 or 160) the piece of the electromagnetic spectrum used by a sender/receiver wireless device during a transmission is. The wider the channel, the more data can be transmitted (the bandwidth from above).

Then, if we can think of bandwidth like the amount of water that flows through a pipe, we can think of the channel bandwidth as the diameter of such a pipe. The bigger the diameter of the pipe, the more water we can push through it in the same unit of time :).

{{< image src="/images/blog/wifi_dfs_linux/channel_bandwidth_pipes.png" position="center" style="border-radius: 8px;" >}}

## Extension Channel

When you configure a WiFi interface, as in an AP, you can set up the channel bandwidth of the iface, but you can also set up its "secondary channel", also called "extension channel", but what the heck is that?

Welp, to understand what an extension channel is, first it's necessary to internalize some of the problems of wireless: it's an open shared medium, there is going to be congestion, period. Some channels are free to use for everybody, others are shared with military, weather, etc. devices, and those have priority. See what problem this has? Channels are a finite resource. We are forced to use only certain channels and share the medium with others, that will cause congestion, because N devices are attempting to transmit "through the same pipe". This was the case up to 802.11b & 802.11g, where they worked only using a SINGLE channel (pipe) to transfer/receive data, can you see the problem?

{{< image src="/images/blog/wifi_dfs_linux/shared_medium.png" position="center" style="border-radius: 8px;" >}}

BUT, someone then realized, the channels of the whole frequency are ADJACENT to each other, right? So... couldn't we then make the device use 2 adjacent channels simultaneously? This way, we should improve the congestion! Right? Right? Ehhh... nope. Exactly because a device is in TWO channels AT THE SAME TIME. So yeah, this will improve speed (the same payload is split over 2 pipes instead of a single one, and the bandwidth will be the sum of both), but it can make congestion even worse. This is called channel bonding, and it was introduced for the first time with 802.11n.

Ok, that said: THAT'S the (secondary|extension) channel! It's the channel that 802.11n/ac/ax/be (or easier: WiFi 4, 5, 6 & 7) add to the primary one when channel bonding is performed to increase the total bandwidth of a network.

{{< image src="/images/blog/wifi_dfs_linux/channel_bonding.png" position="center" style="border-radius: 8px;" >}}

Ohhh also, I just learned that 802.11n/ac - WiFi 4, 5, etc. is another small confusing thing. 802.11\<smh> is the version of a wireless standard defined by the IEEE, whereas things such as "WiFi 5", "WiFi 6", etc. are the MARKETING names given to these standards by the WiFi Alliance (a group of manufacturers).

## Channels on 2.4 GHz & 5 GHz

So now it's easier to understand a bit better what 5 GHz is (and hence its difference from 2.4 GHz). 5 GHz is a frequency spectrum (also called band). WiFi started to use 5 GHz because the channels (the pipes, or you can also see them as highways and their car lanes) available on 2.4 GHz were too crowded (not only used by WiFi, but on some channels of its whole spectrum we also find Bluetooth, microwaves, etc.).

### 2.4 GHz

On 2.4 GHz we find a total of 14 channels to be used for WiFi. Some countries restrict the usage of certain channels. For example, in Europe the usage of 13 channels is allowed, whereas in the USA channels 12 & 13 are only allowed at low power (so most of the hardware sold there disables them) and 14 is forbidden. You can quickly see in the image below how some of these channels on the 2.4 GHz band are overlapping or interfering with each other. But what's "interference"? Well, that's easy: if you, like me, got to use CRT monitors, you might remember that when you were receiving an SMS the monitor screen behaved oddly. Or also with cheap shitty speakers, that you realized you were gonna receive a call on your phone before the call actually arrived because the speakers started to do some QUIKK QUIKK QUIKK strange noises. Well, that's what interference is and what it "looks like" (or sounds like?). Ok, yes, that wasn't with WiFi, but with the GSM network and the cable of the speakers picking up a signal that wasn't intended for them (but for the cell tower, transmitted by the phone) and you could literally hear it, or, as with the CRT, even see it, because its circuits and video cables picked up the bursts of signals of the GSM band (which is 850, 900, 1800 or 1900 MHz, depending on the country, btw!) and that ended up disturbing the control beam of electrons (position or brightness) and that's what made the image shake/flicker for a moment.

So now, take that same principle of interference of GSM + shitty cheap speakers/CRT monitors and carry it over to 2.4 GHz networks/devices and you can get an idea why it's bad 😄.
If you look at the image below, you will see that out of the 14 channels in the 2.4 GHz band, only 3 channels can work without such interference (ehmm, remember what I was saying about CROWDED? Well, ja...)

{{< image src="/images/blog/wifi_dfs_linux/band_2_4ghz.png" position="center" style="border-radius: 8px;" >}}

{{< image src="/images/blog/wifi_dfs_linux/highway_2_4ghz.png" position="center" style="border-radius: 8px;" >}}

### 5 GHz

Because of the congestion problem on 2.4 GHz, 5 GHz started to be used (for the first time on 802.11a in 1999). The 5 GHz band not only has MORE channels than 2.4 GHz, but it also has wider channels (pipe diameters). While channels on 2.4 GHz could only be 20 MHz (well, 40 MHz is possible too, but that will take half of the band!), on 5 GHz they can also be 40, 80 and even 160 MHz, so... higher throughput (amount of data transmitted over a network in a period of time. This means the REAL-world data transfer achieved).
So, in Europe, 5 GHz has almost 5 times (19 * 20 = 380 MHz against ~83 MHz) the usable bandwidth of 2.4 GHz and fewer competing devices. Furthermore, it has ~19 channels free of interference (instead of just 3!). And another difference is that its channels are divided into groups (or sub-bands). For example, the first block has channels 36, 40, 44 and 48 inside, it's called UNII-1 and it's allocated for domestic use (e.g. indoor wireless AP). Then there's, for example, UNII-2A, which is shared with radars (weather, military, etc.) and radars have priority (keep this in mind!). And there are also others, like UNII-3, which shares its frequencies with industrial, scientific and medical devices (ISM). Each of these sub-bands has its own regulations, intended use, etc.

While in 2.4 GHz the channels are sequential, in 5 GHz they aren't, they increment by four. In 5 GHz, each channel step is only 5 MHz, but the usable channels are 20 MHz wide, so they are spaced 20 MHz apart to avoid overlapping (4 * 5 = 20 MHz).

{{< image src="/images/blog/wifi_dfs_linux/band_5ghz.png" position="center" style="border-radius: 8px;" >}}

## Regulatory domains

Ok, so I've been mentioning Europe this, USA that and so on. Well, this has a specific name: regulatory domains. Because the air is an open shared medium, each country decides its own rules on how to use it:

* Which channels you can use
* How much power you can transmit with (this has a direct impact on, for example, how far your WiFi reaches)
* If it's only for indoor use
* If you must check for radars first (DFS, keep reading)

Because of this, you need to set the country when you configure an AP. If you configure the wrong country, you can get into legal trouble. For example, you could be transmitting where you are NOT allowed to.

To give an example, Germany has the following rules set in Linux for channels 100 to 140:

* Up to 500 mW
* DFS is mandatory

Whereas for 36 to 48:

* Up to 200 mW
* Only indoors
* But no DFS

Or, for example, for Uruguay:

* 36 to 48: up to 200 mW (23 dBm), no DFS, and NOT only for indoors
* 52 to 64: up to 200 mW (23 dBm), and DFS is mandatory
* 100 to 140: not in the list, so NOT allowed

You can check both here:

* Germany: https://git.kernel.org/pub/scm/linux/kernel/git/wens/wireless-regdb.git/tree/db.txt?h=master-2026-12-31#n611
* Uruguay: https://git.kernel.org/pub/scm/linux/kernel/git/wens/wireless-regdb.git/tree/db.txt?h=master-2026-12-31#n2222

Both an AP and the client device have their own copy of these rules. The importance of this will be clear later on.

## Dynamic Frequency Selection (DFS)

I said that on 5 GHz, some of these sub-bands are shared with radars. Well, it seems that before WiFi started to use 5 GHz, others were already using it, for example military radars, weather radars & satellite communication. But when WiFi decided to use 5 GHz, the weather community was not involved in the decision (nice! as always, people making decisions without involving the parties that have a stake in it!), and one of the biggest applications of 5 GHz was the Terminal Doppler Weather Radar (https://en.wikipedia.org/wiki/Terminal_Doppler_Weather_Radar), which is a radar to detect hazardous conditions. Without question, yes, this did lead to problems:

{{< image src="/images/blog/wifi_dfs_linux/surprised_pikachu.png" position="center" style="border-radius: 8px;" >}}

So to avoid interference with all these devices that were already using 5 GHz, Dynamic Frequency Selection was created to help prevent interference with them.
When an AP is configured to auto-select channels, it first selects a channel with low interference, then it starts a phase called Channel Availability Check (CAC). This phase can take about 1-3 minutes, but also up to 10 minutes. The AP passively scans that channel for radars. When it finishes, it proceeds to actively look for radar signals (In-Service Monitoring (ISM), so checking something continuously while it's working, without having to stop it). If there's a radar and it was set to automatically select channels, it will notify its clients via a broadcast with a switch-channel event and change to another channel.

I'm living in Germany and clearly the problem I'm gonna mention later on happened here, because of this I will only provide information about DFS channels IN Germany. For another region/country, google it.
So, from what I found on this page of the Freifunk Franken (https://wiki.freifunk-franken.de/w/WLAN_Frequenzen), these are the 5 GHz channels & DFS here in Germany:

{{< image src="/images/blog/wifi_dfs_linux/DE-5ghz-channels.png" position="center" style="border-radius: 8px;" >}}

(Downloaded from the above link)

Take note of this: on 5 GHz, channels 100, 104, 108, 112, 116, 120, 124, {{< big_text >}}128{{< /big_text >}}, 132, 136 and 140 ALL belong to DFS.

## How a device and AP connect: 802.11 Handshake

Yet another new thing I learned! Because of the nature of wireless being a shared open medium, the way a wireless device establishes a connection differs from how it happens over a wired one.

The process of connection (authentication) between a wireless device (let's say a laptop) and an AP goes as follows:

{{< image src="/images/blog/wifi_dfs_linux/wifi_handshake.png" position="center" style="border-radius: 8px;" >}}

This is for WPA2, but only because my hAP ac doesn't support WPA3 (it's MIPS). WPA3, I learned, is also slightly different: instead of the password of the SSID being checked at the end, it already happens in the authentication between the laptop and the AP, in step 2, with a technology called Simultaneous Authentication of Equals (SAE: https://en.wikipedia.org/wiki/Simultaneous_Authentication_of_Equals). What SAE does is that both parties must prove that they know the password at the same time, by following a common Diffie-Hellman with the password and a random secret. This is how it changes the above diagram:

{{< image src="/images/blog/wifi_dfs_linux/wifi_handshake_wpa3.png" position="center" style="border-radius: 8px;" >}}

Keep in mind how the WPA2 handshake works.

## Configuring my hAP ac

So finally now, I can start to delve into what I was doing that led me all the way down the rabbit hole to learn this stuff 😄.
I was configuring one of my MikroTik devices as an AP for some of my VLANs, specifically my MikroTik hAP ac (RB962UiGS-5HacT2HnT - https://mikrotik.com/product/RB962UiGS-5HacT2HnT). I disabled its wlan1 (2.4 GHz) and left only wlan2 (5 GHz) enabled & created some extra virtual interfaces with VLANs from wlan2 so I could have more SSIDs. When I applied the configuration, everything worked fine. I automated it all with an Ansible role, I'm way toooo lazy to do stuff by hand. You can check it here: https://github.com/ceso/ansible_role_routeros_wifi. Please note I decided to NOT use CAPsMAN, but just set up the WiFi on each device. Why? Because in my case it doesn't make that much sense: I will not be having the same SSID across multiple APs AND the need to handle the communications/certificates between CAPs clients & the CAPsManager would be too much overhead without adding that much value. All was fine! Each iface had the correct VLAN assigned, the security profiles, etc. All was fine!
The Ansible configuration code I used with my role was something like this:

```ansible
---
# host_vars/ap_hapac/wifi.yml

# Secrets
# * The passphrases come from Infisical (wifi_passphrase_<name>)
homelab_wifi_secrets:
  - var: routeros_wifi_passphrase_rochefort
    infisical_key: wifi_passphrase_rochefort
  - var: routeros_wifi_passphrase_gorgonzola
    infisical_key: wifi_passphrase_gorgonzola
  - var: routeros_wifi_passphrase_cabrales
    infisical_key: wifi_passphrase_cabrales

# Security profiles
routeros_wireless_security_profiles:
  - name: "ROCHEFORT_SECURITY"
    wpa2-pre-shared-key: "{{ routeros_wifi_passphrase_rochefort }}"
  - name: "GORGONZOLA_SECURITY"
    wpa2-pre-shared-key: "{{ routeros_wifi_passphrase_gorgonzola }}"
  - name: "CABRALES_SECURITY"
    wpa2-pre-shared-key: "{{ routeros_wifi_passphrase_cabrales }}"

# Radios
# * channel-width up to 80 MHz, the radio picks the channel itself; the default is only 20 MHz
# * api_modify needs an ssid in every entry, also for a radio that is off
routeros_wireless_radios:
  - name: "wlan1"
    default-name: "wlan1"
    ssid: "disabled"
    disabled: true
  - name: "wlan2"
    default-name: "wlan2"
    mode: "ap-bridge"
    band: "5ghz-n/ac"
    channel-width: "20/40/80mhz-XXXX"
    frequency: "auto"
    country: "{{ homelab_network['wifi_country'] }}"
    frequency-mode: "regulatory-domain"
    wireless-protocol: "802.11"
    ssid: "ILoveCheese"
    security-profile: "ROCHEFORT_SECURITY"
    vlan-mode: "use-tag"
    vlan-id: "{{ homelab_network['vlans']['rochefort']['id'] }}"
    default-authentication: true
    hide-ssid: false
    disabled: false
routeros_wireless_virtual_interfaces:
  - name: "WLAN_GORGONZOLA"
    master-interface: "wlan2"
    mode: "ap-bridge"
    ssid: "GorgonzolaForEverybody"
    security-profile: "GORGONZOLA_SECURITY"
    vlan-mode: "use-tag"
    vlan-id: "{{ homelab_network['vlans']['gorgonzola']['id'] }}"
    default-authentication: true
    hide-ssid: false
    disabled: false
  - name: "WLAN_CABRALES"
    master-interface: "wlan2"
    mode: "ap-bridge"
    ssid: "CabralesSmellsGreat"
    security-profile: "CABRALES_SECURITY"
    vlan-mode: "use-tag"
    vlan-id: "{{ homelab_network['vlans']['cabrales']['id'] }}"
    default-authentication: true
    hide-ssid: false
    disabled: false

# Bridge ports
# * ether1 is the cable to the router, a trunk; the VLAN of an SSID is its vlan-id
routeros_wifi_trunk_ports:
  # BR_WIFI interface must match "Trunk to router_rb5009" interface
  - interface: "ether1"
    bridge: "BR_WIFI"
    trusted: true
    disabled: false
  - interface: "wlan2"
    bridge: "BR_WIFI"
    trusted: false
    disabled: false
  - interface: "WLAN_GORGONZOLA"
    bridge: "BR_WIFI"
    trusted: false
    disabled: false
  - interface: "WLAN_CABRALES"
    bridge: "BR_WIFI"
    trusted: false
    disabled: false
routeros_wifi_bridge_vlans:
  - comment: "{{ homelab_network['vlans']['rochefort']['name'] }}"
    bridge: "BR_WIFI"
    vlan-ids: "{{ homelab_network['vlans']['rochefort']['id'] }}"
    tagged: "ether1,wlan2"
    untagged: ""
    disabled: false
  - comment: "{{ homelab_network['vlans']['gorgonzola']['name'] }}"
    bridge: "BR_WIFI"
    vlan-ids: "{{ homelab_network['vlans']['gorgonzola']['id'] }}"
    tagged: "ether1,WLAN_GORGONZOLA"
    untagged: ""
    disabled: false
  - comment: "{{ homelab_network['vlans']['cabrales']['name'] }}"
    bridge: "BR_WIFI"
    vlan-ids: "{{ homelab_network['vlans']['cabrales']['id'] }}"
    tagged: "ether1,WLAN_CABRALES"
    untagged: ""
    disabled: false

# eof
```

Then, I connected my phone (iPhone SE 3rd Gen.) to one of its SSIDs: smooth! It worked just as expected!

## The problem: InfinityBook_S_14_v5 + 20/40/80-XXXX + frequency mode auto == FAIL, REPEAT, CRASH!

So the iPhone worked, so the laptop should also do so! Ehh, nope. The moment I connected my laptop (network card is an Intel AX200) it instantly went into a loop where it:
* Tried to connect to WiFi
* Disconnected without reason
* Repeated

Until there literally was NO WiFi card detected anymore. Ethernet worked fine, but it was as if the WiFi adapter didn't even exist. I checked lspci, nmcli, etc. None of them showed the existence of the adapter, strange. Ok, I looked at dmesg and then there were some thread exceptions (well, later I learned it was a firmware crash of the WiFi card. Keep reading!), but I wasn't able to read them at that moment.
This is what I found in dmesg (I anonymized the MAC addr.):

```bash
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: Microcode SW error detected. Restarting 0x0.
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: Start IWL Error Log Dump:
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: Transport status: 0x0000004B, valid: 6
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: Loaded firmware version: 77.563a6e92.0 cc-a0-77.ucode
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00000071 | NMI_INTERRUPT_UMAC_FATAL
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x004EEF72 | interruptlink2
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00015322 | data1
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00001000 | data2
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00000000 | data3
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: Start IWL Error Log Dump:
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: Transport status: 0x0000004B, valid: 7
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x200014FD | ADVANCED_SYSASSERT
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00000000 | umac interruptlink2
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00000082 | umac data1
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0xDEADBEEF | umac data2
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0xDEADBEEF | umac data3
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00340108 | last host cmd
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: IML/ROM dump:
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00000003 | IML/ROM error/state
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00005DD6 | IML/ROM data1
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00000080 | IML/ROM WFPM_AUTH_KEY_0
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: Fseq Registers:
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x60000000 | FSEQ_ERROR_CODE
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x80290021 | FSEQ_TOP_INIT_VERSION
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00050008 | FSEQ_CNVIO_INIT_VERSION
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x0000A503 | FSEQ_OTP_VERSION
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x80000003 | FSEQ_TOP_CONTENT_VERSION
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x4552414E | FSEQ_ALIVE_TOKEN
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00100530 | FSEQ_CNVI_ID
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00000532 | FSEQ_CNVR_ID
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00100530 | CNVI_AUX_MISC_CHIP
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00000532 | CNVR_AUX_MISC_CHIP
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x05B0905B | CNVR_SCU_SD_REGS_SD_REG_DIG_DCDC_VTRIM
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x0000025B | CNVR_SCU_SD_REGS_SD_REG_ACTIVE_VDIG_MIRROR
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00050008 | FSEQ_PREV_CNVIO_INIT_VERSION
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00290021 | FSEQ_WIFI_FSEQ_VERSION
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00290021 | FSEQ_BT_FSEQ_VERSION
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x000000E6 | FSEQ_CLASS_TP_VERSION
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: UMAC CURRENT PC: 0x80472b00
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: LMAC1 CURRENT PC: 0xd0
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: FW error in SYNC CMD PHY_CONTEXT_CMD
[Thu Dec 31 06:41:07 2026] CPU: 3 UID: 0 PID: 1669 Comm: wpa_supplicant Tainted: G           OE       7.2.13-200.fc44.x86_64 #1 PREEMPT(lazy)
[Thu Dec 31 06:41:07 2026] Tainted: [O]=OOT_MODULE, [E]=UNSIGNED_MODULE
[Thu Dec 31 06:41:07 2026] Hardware name: TUXEDO InfinityBook_S_14_v5/L140CU                          , BIOS 1.07.07RTR3 02/17/2020
[Thu Dec 31 06:41:07 2026] Call Trace:
[Thu Dec 31 06:41:07 2026]  <TASK>
[Thu Dec 31 06:41:07 2026]  dump_stack_lvl+0x5d/0x80
[Thu Dec 31 06:41:07 2026]  iwl_trans_pcie_send_hcmd_sync+0x3ae/0x3c0 [iwlwifi]
[Thu Dec 31 06:41:07 2026]  ? __pfx_autoremove_wake_function+0x10/0x10
[Thu Dec 31 06:41:07 2026]  iwl_trans_send_cmd+0x40/0xa0 [iwlwifi]
[Thu Dec 31 06:41:07 2026]  iwl_mvm_send_cmd_pdu+0x77/0xc0 [iwlmvm]
[Thu Dec 31 06:41:07 2026]  iwl_mvm_phy_ctxt_apply+0x408/0x4a0 [iwlmvm]
[Thu Dec 31 06:41:07 2026]  ? iwl_mvm_bt_coex_notif_handle+0x1b7/0x350 [iwlmvm]
[Thu Dec 31 06:41:07 2026]  ? __pfx_iwl_mvm_chanctx_usage_iter+0x10/0x10 [iwlmvm]
[Thu Dec 31 06:41:07 2026]  iwl_mvm_change_chanctx+0x109/0x190 [iwlmvm]
[Thu Dec 31 06:41:07 2026]  drv_change_chanctx+0x47/0xf0 [mac80211]
[Thu Dec 31 06:41:07 2026]  _ieee80211_recalc_chanctx_min_def.part.0+0x54/0x60 [mac80211]
[Thu Dec 31 06:41:07 2026]  ieee80211_assign_link_chanctx+0xab/0x500 [mac80211]
[Thu Dec 31 06:41:07 2026]  ? iwl_mvm_add_chanctx+0x3b/0x50 [iwlmvm]
[Thu Dec 31 06:41:07 2026]  ? ieee80211_add_chanctx+0x5b/0x150 [mac80211]
[Thu Dec 31 06:41:07 2026]  _ieee80211_link_use_channel+0x15c/0x390 [mac80211]
[Thu Dec 31 06:41:07 2026]  ? cfg80211_find_elem_match+0x8c/0xc0 [cfg80211]
[Thu Dec 31 06:41:07 2026]  ieee80211_prep_channel+0x326/0x400 [mac80211]
[Thu Dec 31 06:41:07 2026]  ieee80211_prep_connection+0x3c1/0x5f0 [mac80211]
[Thu Dec 31 06:41:07 2026]  ieee80211_mgd_auth+0x3c1/0x630 [mac80211]
[Thu Dec 31 06:41:07 2026]  ? __cfg80211_get_bss+0x1e4/0x2c0 [cfg80211]
[Thu Dec 31 06:41:07 2026]  cfg80211_mlme_auth+0xb9/0x1f0 [cfg80211]
[Thu Dec 31 06:41:07 2026]  ? nl80211_authenticate+0x417/0x4a0 [cfg80211]
[Thu Dec 31 06:41:07 2026]  nl80211_authenticate+0x436/0x4a0 [cfg80211]
[Thu Dec 31 06:41:07 2026]  genl_family_rcv_msg_doit+0x148/0x1a0
[Thu Dec 31 06:41:07 2026]  genl_family_rcv_msg+0x193/0x290
[Thu Dec 31 06:41:07 2026]  ? __pfx_nl80211_pre_doit+0x10/0x10 [cfg80211]
[Thu Dec 31 06:41:07 2026]  ? __pfx_nl80211_authenticate+0x10/0x10 [cfg80211]
[Thu Dec 31 06:41:07 2026]  ? __pfx_nl80211_post_doit+0x10/0x10 [cfg80211]
[Thu Dec 31 06:41:07 2026]  genl_rcv_msg+0x59/0xb0
[Thu Dec 31 06:41:07 2026]  ? __pfx_genl_rcv_msg+0x10/0x10
[Thu Dec 31 06:41:07 2026]  netlink_rcv_skb+0xcd/0x150
[Thu Dec 31 06:41:07 2026]  genl_rcv+0x28/0x40
[Thu Dec 31 06:41:07 2026]  netlink_unicast+0x2b7/0x3f0
[Thu Dec 31 06:41:07 2026]  netlink_sendmsg+0x21f/0x470
[Thu Dec 31 06:41:07 2026]  ____sys_sendmsg+0x39c/0x3d0
[Thu Dec 31 06:41:07 2026]  ? import_iovec+0x1b/0x30
[Thu Dec 31 06:41:07 2026]  ___sys_sendmsg+0xe1/0x130
[Thu Dec 31 06:41:07 2026]  __sys_sendmsg+0xa4/0x100
[Thu Dec 31 06:41:07 2026]  do_syscall_64+0xe2/0x570
[Thu Dec 31 06:41:07 2026]  ? __sys_setsockopt+0x8c/0x100
[Thu Dec 31 06:41:07 2026]  ? do_syscall_64+0x11f/0x570
[Thu Dec 31 06:41:07 2026]  ? avc_has_perm_noaudit+0x7e/0x150
[Thu Dec 31 06:41:07 2026]  ? avc_has_perm+0x59/0xf0
[Thu Dec 31 06:41:07 2026]  ? sock_has_perm+0xf3/0x120
[Thu Dec 31 06:41:07 2026]  ? _copy_from_user+0x27/0x60
[Thu Dec 31 06:41:07 2026]  ? copy_from_sockptr_offset.constprop.0+0x1e/0x30
[Thu Dec 31 06:41:07 2026]  ? netlink_setsockopt+0x1cb/0x4d0
[Thu Dec 31 06:41:07 2026]  ? do_sock_setsockopt+0xd2/0x1c0
[Thu Dec 31 06:41:07 2026]  ? __sys_setsockopt+0x8c/0x100
[Thu Dec 31 06:41:07 2026]  ? do_syscall_64+0x11f/0x570
[Thu Dec 31 06:41:07 2026]  ? irqentry_exit+0x45/0x740
[Thu Dec 31 06:41:07 2026]  ? do_syscall_64+0x99/0x570
[Thu Dec 31 06:41:07 2026]  ? clear_bhb_loop+0x60/0xb0
[Thu Dec 31 06:41:07 2026]  entry_SYSCALL_64_after_hwframe+0x76/0x7e
[Thu Dec 31 06:41:07 2026] RIP: 0033:0x7fd0dcc7656e
[Thu Dec 31 06:41:07 2026] Code: 4d 89 d8 e8 d4 bd 00 00 4c 8b 5d f8 41 8b 93 08 03 00 00 59 5e 48 83 f8 fc 74 11 c9 c3 0f 1f 80 00 00 00 00 48 8b 45 10 0f 05 <c9> c3 83 e2 39 83 fa 08 75 e7 e8 03 ff ff ff 0f 1f 00 f3 0f 1e fa
[Thu Dec 31 06:41:07 2026] RSP: 002b:00007ffc5f6f56a0 EFLAGS: 00000202 ORIG_RAX: 000000000000002e
[Thu Dec 31 06:41:07 2026] RAX: ffffffffffffffda RBX: 000055f45a93afd0 RCX: 00007fd0dcc7656e
[Thu Dec 31 06:41:07 2026] RDX: 0000000000000000 RSI: 00007ffc5f6f5740 RDI: 0000000000000006
[Thu Dec 31 06:41:07 2026] RBP: 00007ffc5f6f56b0 R08: 0000000000000000 R09: 0000000000000000
[Thu Dec 31 06:41:07 2026] R10: 0000000000000000 R11: 0000000000000202 R12: 000055f45aa1a410
[Thu Dec 31 06:41:07 2026] R13: 00007ffc5f6f5740 R14: 000055f45a941150 R15: 0000000000000000
[Thu Dec 31 06:41:07 2026]  </TASK>
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: PHY ctxt cmd error. ret=-5
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: WRT: Collecting data: ini trigger 4 fired (delay=0ms).
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: Device error - SW reset
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: Failed to send LINK_CONFIG_CMD (action:2): -5
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: PHY ctxt cmd error. ret=-5
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: PHY ctxt cmd error. ret=-5
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: Failed to add PHY context
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: PHY ctxt cmd error. ret=-5
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: Failed to add PHY context
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: PHY ctxt cmd error. ret=-5
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: Failed to add PHY context
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: Failed to send MAC_CONFIG_CMD (action:2): -5
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: failed to update MAC xx:xx:xx:xx:xx:xx
[Thu Dec 31 06:41:08 2026] ieee80211 phy0: Hardware restart was requested
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: restart completed
```

Ok, rebooted the laptop: still, NO WiFi adapter. Then I did a cold shutdown (poweroff, disconnect power, wait for some seconds/minutes, start again). Yes, the adapter was detected again, but it instantly happened again.
Then, this time I booted with an older kernel: same issue.

## Learning to read the crash log!

So, the crash log clearly might have the answer (or at least a clue) of WHY my iPhone was working fine, but my laptop just kept crashing like me on a Monday without coffee just after vacation, every time it attempted to connect to the WiFi network. But I had zero idea HOW to read it, and for this a bit of clauding was going to be a bit better than just googling, so I asked Claude to teach me HOW to read it step by step and interpret it.
I will now try to explain what I understood in my own words, bear with me :)

### Five questions and line fields

It's useful to start by asking the following questions:

1. What was the {{< big_text >}}first{{< /big_text >}} error?
2. Which device and driver?
3. What was it doing at the moment of the crash? (last command, call trace)
4. Is the error the same every time?
5. Was there a recovery after the crash?

Additionally, we need to understand the format of the lines in the kernel log:

```bash
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: Microcode SW error detected.
  └ when                    └ driver └ device     └ message
```

And with this, we already have the answer to question 2:

* Driver: `iwlwifi`, the one Linux uses for Intel WiFi cards
* Device: `0000:06:00.0`, the PCI address of the card. Which card? The log says it too, when the laptop boots: `Detected Intel(R) Wi-Fi 6 AX200`

#### 1. Identifying the first error

When looking at the dump, we can see the first error literally being stated:

```
06:41:01  Detected Intel(R) Wi-Fi 6 AX200     normal
06:41:01  loaded firmware version 77...       normal
06:41:07  Microcode SW error detected         <- OUR FIRST ERROR!
06:41:07  PHY ctxt cmd error. ret=-5          fallout
06:41:08  Failed to send MAC_CONFIG_CMD: -5   fallout
```

Microcode here is basically the card's firmware (https://en.wikipedia.org/wiki/Firmware). The lines that come after it show the fallout, because the firmware was already dead. Then the `-5` describes a Linux error code, specifically `EIO`, which is an I/O error: https://github.com/torvalds/linux/blob/v7.2/include/uapi/asm-generic/errno-base.h#L9. The definition of `EIO` per the kernel documentation (https://docs.kernel.org/userspace-api/media/gen-errors.html):

> EIO: I/O error. Typically used when there are problems communicating with a hardware device. This could indicate broken or flaky hardware. It’s a ‘Something is wrong, I give up!’ type of error.

So, it makes sense, because the firmware was dead (and after a few more crashes, the iface was nowhere to be found).

#### 2. Understanding the firmware dump

Further on in the error dump (after the version of the firmware is given), we can read that the card is describing its own crash:

```bash
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00000071 | NMI_INTERRUPT_UMAC_FATAL
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x200014FD | ADVANCED_SYSASSERT
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00000082 | umac data1
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0xDEADBEEF | umac data2
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0xDEADBEEF | umac data3
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: 0x00340108 | last host cmd
[Thu Dec 31 06:41:07 2026] iwlwifi 0000:06:00.0: FW error in SYNC CMD PHY_CONTEXT_CMD
```

BUT, still not so helpful for me yet. It still seemed cryptic and I had zero idea what that meant, so naja, I just asked Claude to teach me about them, so that I could understand a bit better what it was all about. This is what it told me:

> **`MAC`**: Medium Access Control. The medium is what everybody shares to transmit: in WiFi, the air. If two devices talk at the same time on the same channel, they interfere with each other, so somebody has to control who talks and when. That's the job of the MAC: it listens if the channel is free, waits for its turn, sends, and if no confirmation comes back, sends again. The MAC address only takes its name from here: it's the address that this layer uses to know who each message is from and who it's for. (Source: [MAC](https://en.wikipedia.org/wiki/Medium_access_control))
>
> **`LMAC` / `UMAC`**: The firmware splits the job of the MAC in two. The LMAC (lower MAC) does the urgent part, what I just described: listening, waiting for its turn and sending, all in microseconds. The UMAC (upper MAC) does the part that can wait a bit more, such as managing the connection with the AP. (Source: [Mango 802.11](https://support.mangocomm.com/docs/wlan-user-guide-v2/mac/index.html))
>
> **`NMI`**: Non-Maskable Interrupt. An interrupt is a signal that tells a processor "stop what you are doing and look at this". Many can be ignored for a while ("masked"), but this one can't, so it's used for serious errors. (Source: [NMI](https://en.wikipedia.org/wiki/Non-maskable_interrupt))
>
> **`NMI_INTERRUPT_UMAC_FATAL`**: The LMAC writes this one. It says: "I had to stop, because the UMAC had a fatal error". So the LMAC isn't the guilty one, the UMAC is. (Sources: [dump.c](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/dump.c#L138-L200), [img.c](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/img.c#L104))
>
> **`ADVANCED_SYSASSERT`**: This is just an assert. The usual check inside the code: "this must be true, if not, STOP". For example: "the channel must exist". Here the UMAC did one of those checks, it failed, and it stopped. Which check? That's the number before it, `0x200014FD`. But the driver doesn't have that number in its list, so it only prints this generic name. (Sources: [Assertion](https://en.wikipedia.org/wiki/Assertion_(software_development)), [img.c](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/img.c#L114-L124))
>
> **`umac data1`, `data2`, `data3`**: Three spaces where the UMAC can leave extra details about the error. In this log, `data1` is `0x00000082`, but only Intel knows what it means. The other two are `0xDEADBEEF`, a value used to mark memory where nothing was written yet, so they are probably empty. (Sources: [dump.c](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/dump.c#L85-L87), [Hexspeak](https://en.wikipedia.org/wiki/Hexspeak))
>
> **`PHY_CONTEXT_CMD`**: PHY is the physical layer: the radio, what really goes through the air. A PHY context is a group of settings for that radio: which band, which channel, how wide, and on which side the extension channels are. And CMD is command. So with this command the driver tells the card: "set your radio like THIS". (Sources: [commands.h](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/api/commands.h#L79-L84), [phy-ctxt.h](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/api/phy-ctxt.h#L57-L71))
>
> **`last host cmd`**: The last command the UMAC received before it crashed. Its number is `0x00340108`, and the `08` at the end means `PHY_CONTEXT_CMD`. (Sources: [dump.c](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/dump.c#L92), [commands.h](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/api/commands.h#L84))
>
> **`FW error in SYNC CMD PHY_CONTEXT_CMD`**: SYNC means that the driver sends the command and waits for the answer. It was waiting for the answer to "set your radio like THIS", and the firmware (FW) crashed instead. (Source: [tx.c](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/pcie/gen1_2/tx.c#L2580-L2609))

So the firmware dump is telling us what I observed on the laptop: the laptop attempts to connect, something happens, loop -> then it crashes. But with the detail that this happens BEFORE the laptop even talks to the AP. The AP announces its band, channel and width. The driver tells the card to use them and: BOOM. Remember the handshake? It died at the end of step 1, before even saying "Hi" in step 2!

So far then, we can start to suspect a likely issue in the firmware. Which would explain why my iPhone worked but the laptop didn't. The Intel AX200 is having a problem with how it reacts to what the AP announces.

#### 3. Reading the call trace

The call trace shows which function called which. If, like me, you have some experience troubleshooting Java stack traces in production, this is not so different: you read it from bottom to top. But my problem here was to identify WHERE to start reading. Again, I asked Claude and it told me the starting point is the request from a program. Why? Because a program can't touch the hardware directly, it has to ask the kernel to do it, and it does that with a system call (https://man7.org/linux/man-pages/man2/syscalls.2.html). Here the program is `wpa_supplicant` (the one that handles the WiFi connections), and its request enters the kernel through `__sys_sendmsg` (https://github.com/torvalds/linux/blob/v7.2/net/socket.c#L2753-L2776). That's the function of the kernel behind `sendmsg` (https://man7.org/linux/man-pages/man2/sendmsg.2.html), the system call to send a message through a socket. Via the socket, a "join this network" message is sent to the kernel. From there, each function of the kernel calls the next one, until the last one sends the command to the card. In other words:

```bash
# Comm: the program that made the request, here wpa_supplicant
[Thu Dec 31 06:41:07 2026] CPU: 3 UID: 0 PID: 1669 Comm: wpa_supplicant Tainted: G           OE       7.2.13-200.fc44.x86_64 #1 PREEMPT(lazy)
--- STRIPPED ---
[Thu Dec 31 06:41:07 2026] Call Trace:
--- STRIPPED ---

# 5. Send the command, the firmware dies
# [iwlwifi]: the kernel module the function belongs to
# +0x3ae/0x3c0: the position inside the function / the size of the function
#   in decimal: byte 942 of 960, so almost at the end of the function
#   https://github.com/torvalds/linux/blob/v7.2/kernel/kallsyms.c#L471-L491
#   https://docs.kernel.org/core-api/printk-formats.html#symbols-function-pointers
[Thu Dec 31 06:41:07 2026]  iwl_trans_pcie_send_hcmd_sync+0x3ae/0x3c0 [iwlwifi]

# Lines starting with ?: unreliable leftovers, skip them on a first read
[Thu Dec 31 06:41:07 2026]  ? __pfx_autoremove_wake_function+0x10/0x10
--- STRIPPED ---

# 4. Set the channel on the card
# phy_ctxt = PHY context: the settings of the radio (band, channel, width...)
# apply: the driver sends them to the card, and it does it with our old friend -> PHY_CONTEXT_CMD
#   https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/mvm/phy-ctxt.c#L196-L243
[Thu Dec 31 06:41:07 2026]  iwl_mvm_phy_ctxt_apply+0x408/0x4a0 [iwlmvm]
--- STRIPPED ---

# 3. Prepare the channel
# mac80211: the part of the kernel with the WiFi logic that is common to many cards
# prep_channel: reads what the AP announced (channel, width...), decides with that
# which channel and width to use, and asks the driver to use them
#   https://github.com/torvalds/linux/blob/v7.2/net/mac80211/mlme.c#L6708-L6796
[Thu Dec 31 06:41:07 2026]  ieee80211_prep_channel+0x326/0x400 [mac80211]
--- STRIPPED ---

# 2. "Join this network"
# nl80211 = netlink + 802.11 (the WiFi standard)
# netlink: the sockets that programs and the kernel use to talk to each other
#   https://man7.org/linux/man-pages/man7/netlink.7.html
# authenticate: the program asks to authenticate with the AP (NOT the password yet!)
#   https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/nl80211.h#L598-L615
# WHY "join this network"? To join a WiFi, first you authenticate and then you
# associate, so this is the first step
[Thu Dec 31 06:41:07 2026]  nl80211_authenticate+0x436/0x4a0 [cfg80211]
--- STRIPPED ---

# 1. Request from a program, ENTRY POINT
[Thu Dec 31 06:41:07 2026]  __sys_sendmsg+0xa4/0x100
--- STRIPPED ---

# RIP, RAX, Code: state of the processor
[Thu Dec 31 06:41:07 2026] RIP: 0033:0x7fd0dcc7656e
--- STRIPPED ---
[Thu Dec 31 06:41:07 2026] RAX: ffffffffffffffda RBX: 000055f45a93afd0 RCX: 00007fd0dcc7656e
--- STRIPPED ---
```

We can conclude then:

* `wpa_supplicant` makes a request
* The request is: join this network!
* The kernel reads what the AP announced and chooses the channel and width
* The driver sends them to the card
* The firmware is dead

#### 4. Look for a pattern

We can observe one of these two:

* The same code and command happen every time: this suggests a bug with a specific trigger! And we can see them 6/6
* If we had seen different errors each time, this could signal hardware, power or overheating as the culprit, but that's not the case here

#### 5. Was there a recovery?

Kind of. The driver noticed the firmware was dead and tried to bring the card back, again and again:

```bash
[Thu Dec 31 06:41:08 2026] iwlwifi 0000:06:00.0: restart completed
--- STRIPPED ---
[Thu Dec 31 06:41:11 2026] iwlwifi 0000:06:00.0: Device error - reprobe!
--- STRIPPED ---
[Thu Dec 31 06:41:19 2026] iwlwifi 0000:06:00.0: restart completed
--- STRIPPED ---
[Thu Dec 31 06:41:23 2026] iwlwifi 0000:06:00.0: Device error - reprobe!
--- STRIPPED ---
[Thu Dec 31 06:41:27 2026] iwlwifi 0000:06:00.0: Device error - reprobe!
--- STRIPPED ---
[Thu Dec 31 06:41:31 2026] iwlwifi 0000:06:00.0: scheduling reset (mode=5)
```

But every time it came back, the laptop attempted to connect again to the same AP, on the same channel, and: BOOM, again. 6 crashes in 24 seconds! After the last one, the card never came back. That's why `lspci` & `nmcli` didn't show it anymore, and why I needed a cold shutdown.

## Attempting a fix: AP without auto settings

So, at this point it was clear that there was likely a bug lurking in the firmware, but at that moment, I actually didn't know any of the background concepts of WiFi I've presented at the beginning. And this point is where I started to learn them.

So I was asking myself: Ok, something is clearly going on in the firmware. But, why doesn't it happen when I connect my laptop to the ISP router? Is there anything different that actually doesn't make the firmware end up in this edge case? And the answer is: yes.

### Looking at the ISP router

I started to do some google-fu and ran into this Tuxedo article: https://www.tuxedocomputers.com/en/Infos/Help-Support/Frequently-asked-questions/I-have-problems-with-my-Wi-Fi-connection.tuxedo. This part was of particular interest to me:

> Connection interruptions in the 5 GHz radio network
>
> If you experience frequent disconnects in the 5 GHz radio network, this may be due to the fact that your router receives radar signals and these have priority over the wifi signal, thus temporarily disabling wireless. The source of the radar signals can be privileged users such as air traffic control, military or weather services. AVM's FRITZ!Box usually takes care of this itself, as it initially only releases radio channels 36 to 48 in the 5 GHz radio network after a restart. The check which goes by Zero Wait DFS (Dynamic Frequency Selection) can take up to 10 minutes, during which time the FRITZ!Box automatically switches to the 2.4 GHz network. Only after the check for privileged users in the higher channels, the channels 52 to 140 are released for your wifi chip. This check also takes place periodically during operation. For the automatic switch to work, the same names must be assigned in the FRITZ!Box for the 2.4 GHz and 5 GHz radio network. In the log of your router you can find out if radar from privileged users are the reason for your dropouts. If you experience frequent dropouts, you can restrict the 5 GHz band to channels 36, 40, 44 and 48 in the settings. Routers that lack the DFS feature are only allowed to use channels up to 48 in the EU.

I asked a couple of friends if they had any experience with such problems (I also referenced that article), and one of them told me to ensure the regulation settings of my MikroTik AP were correct, because otherwise some legal issues can arise from it.

I reconnected the ISP router, logged in and started to look at the Wi-Fi settings it had. The first thing I noticed is that under channels it was set to `auto`, but what caught my eye was a checked checkbox with `Do not use weather radar channels 116 to 128`. Which was of interest right away, because it led back to the Tuxedo article, hhmmm...
Then I looked at the logs again, and look what I found:

```bash
Dec 31 06:05:07 laptop wpa_supplicant[1947]: wlp6s0: SME: Trying to authenticate with xx:xx:xx:xx:xx:xx (SSID='ILoveCheese' freq=5640 MHz)
Dec 31 06:05:07 laptop kernel: iwlwifi 0000:06:00.0: FW error in SYNC CMD PHY_CONTEXT_CMD
--- STRIPPED ---
Dec 31 06:41:07 laptop wpa_supplicant[1669]: wlp6s0: SME: Trying to authenticate with xx:xx:xx:xx:xx:xx (SSID='ILoveCheese' freq=5640 MHz)
Dec 31 06:41:07 laptop kernel: iwlwifi 0000:06:00.0: FW error in SYNC CMD PHY_CONTEXT_CMD
--- STRIPPED ---
Dec 31 07:20:13 laptop wpa_supplicant[1745]: wlp6s0: SME: Trying to authenticate with xx:xx:xx:xx:xx:xx (SSID='ILoveCheese' freq=5640 MHz)
Dec 31 07:20:13 laptop kernel: iwlwifi 0000:06:00.0: FW error in SYNC CMD PHY_CONTEXT_CMD
```

Do you notice? The frequency of the channel the AP was on was `5640`. This is when I found the table of DFS in Germany and that `5640 MHz == Channel 128`. And this channel `128` was there EVERY SINGLE TIME my laptop crashed. And that channel is one of those the ISP router was avoiding in its configuration!
This is the moment I fully went down the rabbit hole and started to learn about DFS, Channels, Channel Bandwidth, etc.

### Attempting a fix (spoiler: it worked)

So, at this point I still wasn't fully understanding all of this mumbo jumbo of 5 GHz and its channels, the radars and DFS stuff. And I started to do a bit more of clauding to try to really understand them. From it, I ended up going with a small fix: instead of configuring the AP as `20/40/80-XXXX` I was going to set it as `20/40/80-Ceee` and the frequency to `5180`, because this was one of the channels that don't share anything with radars. But wait, what's the difference between `-XXXX` and `-Ceee`, or the other available ones: `eCee`, `eeCe` or `eeeC`?
Each letter is a 20 MHz channel: `C` is the control (main) channel and each `e` is an extension channel (https://manual.mikrotik.com/docs/cli-reference/interface/wireless/). So, for the block of channels 36 to 48, for MikroTik that's:

* `XXXX`: The AP automatically selects which one is the main channel
* `Ceee`: Main channel 36 (5180 MHz), extension channels: 40, 44 and 48
* `eCee`: Main channel 40 (5200 MHz), extension channels: 36, 44 and 48
* `eeCe`: Main channel 44 (5220 MHz), extension channels: 36, 40 and 48
* `eeeC`: Main channel 48 (5240 MHz), extension channels: 36, 40 and 44

And if the channel is only 40 MHz wide (`20/40mhz`), there are just 2 letters:

* `XX`: The AP automatically selects which one is the main channel
* `Ce`: The extension channel is above the main one. For example: main channel 36 (5180 MHz), extension channel: 40
* `eC`: The extension channel is below the main one. For example: main channel 40 (5200 MHz), extension channel: 36

The number in between ( ) is the center frequency of the main channel, and it's what you set as `frequency` in the MikroTik. It comes from: 5000 + (channel * 5), so for channel 36: 5000 + (36 * 5) = 5180 MHz.

In my configuration of the hAP ac, this basically implied changing it to:

```ansible
    # 36 Ceee, 40 eCee, 44 eeCe, 48 eeeC
    channel-width: "20/40/80mhz-Ceee"
    # 5180 = Channel 36 (C)
    frequency: "5180"
```

I could have left the `frequency` as `auto`, but that could also imply that I run into an edge case where the AP chooses a channel shared with radars again, or one where `Ceee` doesn't fit: for example, with `128` as the main channel, the extension channels would be `132`, `136` and `140`, and that's not a valid 80 MHz block. Although I haven't checked if MikroTik prevents that second case by itself.

The moment I applied this change and attempted to connect my laptop, the network card stopped dying, and the connection stayed stable!

## Noticing another issue: Intermittency on the ISP router

After the change was applied to the AP and my network was stable, I was still looking around to see if I could find yet another clue to understand the whole idea of the issues. And I noticed something I missed before: while the ISP router didn't have my net card crashing and dying, it did have a problem: it intermittently switched back and forth between channels 40 and 100 every 20-40 seconds!

```bash
Dec 31 16:40:20 laptop wpa_supplicant[1727]: wlp6s0: CTRL-EVENT-CHANNEL-SWITCH freq=5500 ht_enabled=1 ch_offset=1 ch_width=160 MHz cf1=5570 cf2=0
Dec 31 16:41:01 laptop wpa_supplicant[1727]: wlp6s0: CTRL-EVENT-CHANNEL-SWITCH freq=5200 ht_enabled=1 ch_offset=-1 ch_width=160 MHz cf1=5250 cf2=0
Dec 31 16:41:22 laptop wpa_supplicant[1727]: wlp6s0: CTRL-EVENT-CHANNEL-SWITCH freq=5500 ht_enabled=1 ch_offset=1 ch_width=160 MHz cf1=5570 cf2=0
Dec 31 16:42:03 laptop wpa_supplicant[1727]: wlp6s0: CTRL-EVENT-CHANNEL-SWITCH freq=5200 ht_enabled=1 ch_offset=-1 ch_width=160 MHz cf1=5250 cf2=0
Dec 31 16:42:23 laptop wpa_supplicant[1727]: wlp6s0: CTRL-EVENT-CHANNEL-SWITCH freq=5500 ht_enabled=1 ch_offset=1 ch_width=160 MHz cf1=5570 cf2=0
Dec 31 16:43:04 laptop wpa_supplicant[1727]: wlp6s0: CTRL-EVENT-CHANNEL-SWITCH freq=5200 ht_enabled=1 ch_offset=-1 ch_width=160 MHz cf1=5250 cf2=0
```

`freq` is the main channel: (5500 - 5000) / 5 = `100`, and (5200 - 5000) / 5 = `40`.

Maybe something with congestion? I have usually experienced intermittency when using the laptop of my employer, especially when I'm in meetings, maybe it's related? Honestly I never debugged that issue on that one, but maybe this is the cause: the configuration of the ISP router. I need to see how it behaves with my hAP ac, but likely there will be no issues.

## Drawing a possible cause for the crashes

I kept reading some things, trying to understand others, and also asked another friend of mine if he might have a clue or experience with it. He right away said: firmware. But one thing of interest he pointed out to me was to check the `regdb` of my laptop, which I did, and there was something interesting as well:

```bash
iw reg get                                                                                                                              (07:10:31 CET)
global
country DE: DFS-ETSI
        (2400 - 2483 @ 40), (N/A, 20), (N/A)
        (5150 - 5250 @ 80), (N/A, 23), (N/A), NO-OUTDOOR, AUTO-BW
        (5250 - 5350 @ 80), (N/A, 20), (0 ms), NO-OUTDOOR, DFS, AUTO-BW
        (5470 - 5725 @ 160), (N/A, 26), (0 ms), DFS
        (5725 - 5875 @ 80), (N/A, 13), (N/A)
        (5945 - 6425 @ 320), (N/A, 23), (N/A), NO-OUTDOOR
        (57000 - 66000 @ 2160), (N/A, 40), (N/A)

phy#0 (self-managed)
country EU: DFS-UNSET
        (2402 - 2437 @ 40), (6, 22), (N/A), AUTO-BW, NO-HT40MINUS, NO-80MHZ, NO-160MHZ
        (2422 - 2462 @ 40), (6, 22), (N/A), AUTO-BW, NO-80MHZ, NO-160MHZ
        (2447 - 2482 @ 40), (6, 22), (N/A), AUTO-BW, NO-HT40PLUS, NO-80MHZ, NO-160MHZ
        (5170 - 5190 @ 160), (6, 22), (N/A), NO-OUTDOOR, AUTO-BW, IR-CONCURRENT, NO-HT40MINUS, NO-320MHZ, PASSIVE-SCAN
        (5190 - 5210 @ 160), (6, 22), (N/A), NO-OUTDOOR, AUTO-BW, IR-CONCURRENT, NO-HT40PLUS, NO-320MHZ, PASSIVE-SCAN
        (5210 - 5230 @ 160), (6, 22), (N/A), NO-OUTDOOR, AUTO-BW, IR-CONCURRENT, NO-HT40MINUS, NO-320MHZ, PASSIVE-SCAN
        (5230 - 5250 @ 160), (6, 22), (N/A), NO-OUTDOOR, AUTO-BW, IR-CONCURRENT, NO-HT40PLUS, NO-320MHZ, PASSIVE-SCAN
        (5250 - 5270 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40MINUS, NO-320MHZ, PASSIVE-SCAN
        (5270 - 5290 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40PLUS, NO-320MHZ, PASSIVE-SCAN
        (5290 - 5310 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40MINUS, NO-320MHZ, PASSIVE-SCAN
        (5310 - 5330 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40PLUS, NO-320MHZ, PASSIVE-SCAN
        (5490 - 5510 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40MINUS, NO-320MHZ, PASSIVE-SCAN
        (5510 - 5530 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40PLUS, NO-320MHZ, PASSIVE-SCAN
        (5530 - 5550 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40MINUS, NO-320MHZ, PASSIVE-SCAN
        (5550 - 5570 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40PLUS, NO-320MHZ, PASSIVE-SCAN
        (5570 - 5590 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40MINUS, NO-320MHZ, PASSIVE-SCAN
        (5590 - 5610 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40PLUS, NO-320MHZ, PASSIVE-SCAN
        (5610 - 5630 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40MINUS, NO-320MHZ, PASSIVE-SCAN
        (5630 - 5650 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40PLUS, NO-320MHZ, PASSIVE-SCAN
        (5650 - 5670 @ 80), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40MINUS, NO-160MHZ, NO-320MHZ, PASSIVE-SCAN
        (5670 - 5690 @ 80), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40PLUS, NO-160MHZ, NO-320MHZ, PASSIVE-SCAN
        (5690 - 5710 @ 80), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40MINUS, NO-160MHZ, NO-320MHZ, PASSIVE-SCAN
        (5710 - 5730 @ 80), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40PLUS, NO-160MHZ, NO-320MHZ, PASSIVE-SCAN
        (5735 - 5755 @ 80), (6, 22), (N/A), AUTO-BW, NO-HT40MINUS, NO-160MHZ, NO-320MHZ
        (5755 - 5775 @ 80), (6, 22), (N/A), AUTO-BW, NO-HT40PLUS, NO-160MHZ, NO-320MHZ
        (5775 - 5795 @ 80), (6, 22), (N/A), AUTO-BW, NO-HT40MINUS, NO-160MHZ, NO-320MHZ
        (5795 - 5815 @ 80), (6, 22), (N/A), AUTO-BW, NO-HT40PLUS, NO-160MHZ, NO-320MHZ
        (5815 - 5835 @ 20), (6, 22), (N/A), AUTO-BW, NO-HT40MINUS, NO-HT40PLUS, NO-80MHZ, NO-160MHZ, NO-320MHZ
```

The fields of this output are as follows:

```bash
# global: the rules of the country (DE), from the regdb of Linux
# phy#0 (self-managed): the rules of the card itself, the ones my AX200 really uses
# DFS-ETSI: which DFS rules apply, ETSI are the European ones (UNSET: not specified)

(5630 - 5650 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40PLUS, NO-320MHZ, PASSIVE-SCAN
 │      │      │      │  │     │      │    │        │            │          └ can only listen, it can't be the first one to transmit
 │      │      │      │  │     │      │    │        │            └ 320 MHz is NOT allowed
 │      │      │      │  │     │      │    │        └ 40 MHz with the extension channel above is NOT allowed
 │      │      │      │  │     │      │    └ can be joined with the ranges next to it to make a wider channel
 │      │      │      │  │     │      └ shared with radars, DFS is mandatory
 │      │      │      │  │     └ time listening for radars before using the channel (our old friend -> CAC)
 │      │      │      │  └ max transmit power (dBm)
 │      │      │      └ max antenna gain (dBi)
 │      │      └ max channel bandwidth in MHz
 │      └ where the channel ends, in MHz (so the center is 5640 = channel 128)
 └ where the channel starts, in MHz

# 0 ms doesn't mean "no check", it means the default time is used
#   https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/nl80211.h#L4887-L4895
# N/A: not specified
# NO-HT40MINUS: the opposite of PLUS, the extension channel below is NOT allowed
# NO-80MHZ, NO-160MHZ: same as NO-320MHZ, that channel bandwidth is NOT allowed
# NO-OUTDOOR: only for indoor use
#   https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/nl80211.h#L4975-L4992
```

Now, having an understanding of how to read it, these 2 lines are interesting:

```bash
(5610 - 5630 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40MINUS, NO-320MHZ, PASSIVE-SCAN
(5630 - 5650 @ 160), (6, 22), (0 ms), DFS, AUTO-BW, NO-HT40PLUS, NO-320MHZ, PASSIVE-SCAN
```

It basically states that my card has the rule `NO-HT40PLUS` on channel `128` (5630 - 5650, the center is 5640). `HT40` is a 40 MHz channel and `PLUS` is the extension channel going above, so it doesn't allow a main channel `128` with the extension channel above: 128 + 132. BUT it does allow `128` with the extension channel below: 124 + 128. In MikroTik words: on `128`, `Ce` is NOT allowed, but `eC` is.
Every time I observed my card crash, it was likely because the AP was on `128` with the extra width {{< big_text >}}above{{< /big_text >}} (128 + 132).

{{< image src="/images/blog/wifi_dfs_linux/crash_128_132.png" position="center" style="border-radius: 8px;" >}}

In other words, the likely cause of the crashes is a bug in the firmware of the Intel AX200 (even present in the version I'm using: `77.3cda2a2c.0`), which gets triggered under a specific condition where the AP announces channel `128` with the extension channel above, and instead of just reporting it's not supported, it crashes. This theory also gets kind of backed up by this GitHub thread I found: https://github.com/lakinduakash/linux-wifi-hotspot/issues/549. Although their issue is NOT when connecting to an AP, but when having the device as a hotspot, the symptoms are quite similar.

Maybe I could grab the harness of REA (Reverse Engineer Anything: https://github.com/morluto/rea) and try to reverse the firmware and then have the LLM patch it? I don't know, but that's for another moment.

Anyway, I spent the entire night of the 01.01.2027 writing this, I need to catch some sleep...

Happy new year and happy hacking & debugging 😄🎉!

## References

### Book

* [The Wireless Cookbook, Bill Zimmerman (No Starch Press, ISBN 978-1-7185-0436-3)](https://nostarch.com/wireless-cookbook)

### WiFi, DFS & regulatory domains

* [WLAN frequencies in Germany (Freifunk Franken)](https://wiki.freifunk-franken.de/w/WLAN_Frequenzen)
* [Terminal Doppler Weather Radar](https://en.wikipedia.org/wiki/Terminal_Doppler_Weather_Radar)
* [Simultaneous Authentication of Equals (SAE)](https://en.wikipedia.org/wiki/Simultaneous_Authentication_of_Equals)
* [Medium Access Control (MAC)](https://en.wikipedia.org/wiki/Medium_access_control)
* [LMAC & UMAC (Mango 802.11)](https://support.mangocomm.com/docs/wlan-user-guide-v2/mac/index.html)
* [Linux regdb: Germany](https://git.kernel.org/pub/scm/linux/kernel/git/wens/wireless-regdb.git/tree/db.txt?h=master-2026-12-31#n611)
* [Linux regdb: Uruguay](https://git.kernel.org/pub/scm/linux/kernel/git/wens/wireless-regdb.git/tree/db.txt?h=master-2026-12-31#n2222)

### MikroTik

* [hAP ac (RB962UiGS-5HacT2HnT)](https://mikrotik.com/product/RB962UiGS-5HacT2HnT)
* [Wireless interface: channel-width, frequency, etc.](https://manual.mikrotik.com/docs/cli-reference/interface/wireless/)
* [My Ansible role](https://github.com/ceso/ansible_role_routeros_wifi)

### Troubleshooting

* [Tuxedo: I have problems with my Wi-Fi connection](https://www.tuxedocomputers.com/en/Infos/Help-Support/Frequently-asked-questions/I-have-problems-with-my-Wi-Fi-connection.tuxedo)
* [GitHub issue: Intel AX200 firmware crashes when starting a 5 GHz AP](https://github.com/lakinduakash/linux-wifi-hotspot/issues/549)

### Reading the crash

* [Firmware](https://en.wikipedia.org/wiki/Firmware)
* [Non-maskable interrupt (NMI)](https://en.wikipedia.org/wiki/Non-maskable_interrupt)
* [Assertion](https://en.wikipedia.org/wiki/Assertion_(software_development))
* [Hexspeak (0xDEADBEEF)](https://en.wikipedia.org/wiki/Hexspeak)
* [Generic error codes (kernel documentation)](https://docs.kernel.org/userspace-api/media/gen-errors.html)
* [Format of the symbols, such as +0x3ae/0x3c0 (kernel documentation)](https://docs.kernel.org/core-api/printk-formats.html#symbols-function-pointers)
* [System calls](https://man7.org/linux/man-pages/man2/syscalls.2.html)
* [sendmsg](https://man7.org/linux/man-pages/man2/sendmsg.2.html)
* [netlink](https://man7.org/linux/man-pages/man7/netlink.7.html)

### Linux source code (v7.2)

* [errno-base.h: EIO](https://github.com/torvalds/linux/blob/v7.2/include/uapi/asm-generic/errno-base.h#L9)
* [socket.c: __sys_sendmsg](https://github.com/torvalds/linux/blob/v7.2/net/socket.c#L2753-L2776)
* [kallsyms.c: position/size of a function](https://github.com/torvalds/linux/blob/v7.2/kernel/kallsyms.c#L471-L491)
* [mlme.c: ieee80211_prep_channel](https://github.com/torvalds/linux/blob/v7.2/net/mac80211/mlme.c#L6708-L6796)
* [nl80211.h: authenticate](https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/nl80211.h#L598-L615)
* [nl80211.h: fields of the rules](https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/nl80211.h#L4887-L4895)
* [nl80211.h: flags of the rules](https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/nl80211.h#L4975-L4992)
* [iwlwifi, phy-ctxt.c: iwl_mvm_phy_ctxt_apply](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/mvm/phy-ctxt.c#L196-L243)
* [iwlwifi, phy-ctxt.h: what's inside PHY_CONTEXT_CMD](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/api/phy-ctxt.h#L57-L71)
* [iwlwifi, commands.h: PHY_CONTEXT_CMD](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/api/commands.h#L79-L84)
* [iwlwifi, img.c: NMI_INTERRUPT_UMAC_FATAL](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/img.c#L104)
* [iwlwifi, img.c: ADVANCED_SYSASSERT](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/img.c#L114-L124)
* [iwlwifi, dump.c: umac data](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/dump.c#L85-L87)
* [iwlwifi, dump.c: last host cmd](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/dump.c#L92)
* [iwlwifi, dump.c: LMAC error log](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/fw/dump.c#L138-L200)
* [iwlwifi, tx.c: FW error in SYNC CMD](https://github.com/torvalds/linux/blob/v7.2/drivers/net/wireless/intel/iwlwifi/pcie/gen1_2/tx.c#L2580-L2609)

### Misc

* [REA (Reverse Engineer Anything)](https://github.com/morluto/rea)
