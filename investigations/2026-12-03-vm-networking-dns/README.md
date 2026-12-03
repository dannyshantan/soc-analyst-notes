# VM Networking & DNS Traffic Analysis

**Date:** 2026-12-03
**Environment:** Kali Linux VM on VirtualBox (NAT), Windows 11 host
**MITRE ATT&CK relevance:** T1071.004 (Application Layer Protocol: DNS), T1590 (Gather Victim Network Information)

## Summary

- **What happened:** On 2026-12-03 I mapped my Kali VM's network path, resolved and pinged external hosts, and captured live DNS traffic on `eth0` with tcpdump.
- **Indicators:** VM `10.0.2.15` (MAC `08:00:27:1f:b7:23`, VirtualBox OUI) · gateway `10.0.2.2` · resolver `10.2.0.1` (VPN-provided) · google.com → `74.125.200.x` / `74.125.68.x` · ICMP replies with TTL 255
- **Verdict:** Benign lab traffic. Two artefacts worth noting: (1) TTL 255 comes from VirtualBox NAT, not the remote host; (2) DNS is going through the host's VPN resolver, which bypasses ISP DNS filtering.
- **Next step:** Close. Follow-up labs: Wireshark analysis of a saved pcap, `dig +trace`, Bridged vs NAT comparison.

## Objective

Map how my analyst VM actually reaches the internet, then capture and decode real DNS traffic. I also wanted to spot the places where the virtualisation layer distorts what the packets show.

## 1. Interface & route recon

```bash
ip addr
ip -br addr
ip route
```

| Field | Value | Meaning |
|---|---|---|
| Interface | `eth0`, state UP, MTU 1500 | Standard Ethernet NIC |
| MAC | `08:00:27:1f:b7:23` | `08:00:27` is **VirtualBox's OUI**, so the MAC alone identifies the machine as a VirtualBox VM |
| IPv4 | `10.0.2.15/24` | Default VirtualBox NAT address |
| Default gateway | `10.0.2.2` | VirtualBox NAT engine, not my home router |
| IPv6 | `fd17:...` (ULA) + `fe80:...` (link-local) | Private/internal IPv6 only, not globally routable |

**Analyst note:** VM MAC prefixes (`08:00:27` VirtualBox, `00:0C:29`/`00:50:56` VMware, `00:15:5D` Hyper-V) are a fast way to tell virtual hosts from physical ones in DHCP or ARP logs. Malware uses the same trick to detect sandboxes.

![ip addr, ip route, nslookup](screenshots/01-ip-route-nslookup.webp)

## 2. DNS resolution

```bash
nslookup google.com
```

- **Resolver used:** `10.2.0.1:53`. VirtualBox NAT usually hands out `10.0.2.3`, so this resolver came from the **host's DNS configuration**. `10.2.0.1` is the internal resolver address ProtonVPN uses, which points to the host running through a VPN.
- **Answers:** 6 × A records (`74.125.200.x`) and 4 × AAAA records (`2404:6800:4003:c02::x`). Google uses multiple records for load balancing.
- **"Non-authoritative answer"** means the reply came from a recursive resolver's cache, not from Google's own nameservers.

## 3. ICMP reachability, and a NAT artefact

```bash
ping -c 4 google.com
```

- 4/4 received, 0% loss, RTT ≈ 71–77 ms
- Reverse DNS on the replying IP: `sa-in-f102.1e100.net` (`1e100.net` is Google's infrastructure domain)
- **TTL = 255** ⚠️

### Why TTL = 255 is wrong

Real replies from Google usually arrive with a TTL of around 110–120, because each router hop subtracts 1. A TTL of exactly 255 means the reply was **made up locally by VirtualBox's NAT engine**: it handles ICMP for the guest and gives the reply a fresh TTL.

**Takeaway:** TTL is normally useful for OS fingerprinting (Linux starts at 64, Windows at 128, network gear at 255) and for estimating hop count. **Behind NAT/proxy layers it can't be trusted.** I check what sits between the sensor and the target before reading meaning into TTL.

The RTT of about 72 ms is also high for Google from Bangalore, which fits traffic going out through a VPN.

## 4. DNS filtering test

I resolved and pinged a website that Indian ISPs block at the DNS level.

- It resolved to the site's **real CDN IP**, with matching reverse DNS, and answered pings.
- **No DNS filtering happened**, because queries went to the VPN's resolver (`10.2.0.1`) and never reached the ISP's resolver, where the blocklist lives.

**Defender's view:** this is the same reason organisations:
- force all DNS through internal resolvers or protective DNS
- alert on outbound UDP/TCP 53 to anything that isn't an approved resolver
- watch for DoH (DNS over HTTPS on 443) and VPN clients that bypass DNS controls

## 5. Packet capture: DNS on the wire

```bash
tcpdump --version          # tcpdump 4.99.5, libpcap 1.10.5
sudo tcpdump -ni eth0 port 53
```

Flags: `-n` don't resolve names (faster, avoids generating more DNS traffic), `-i eth0` interface, `port 53` BPF filter for DNS.

Captured (abridged):

```
10.0.2.15.57671 > 10.2.0.1.53: 33101+ A? google.com. (28)
10.2.0.1.53 > 10.0.2.15.57671: 33101 6/0/0 A 74.125.68.138, A 74.125.68.139, ... (124)
10.0.2.15.53561 > 10.2.0.1.53: 16850+ AAAA? google.com. (28)
10.2.0.1.53 > 10.0.2.15.53561: 16850 4/0/0 AAAA 2404:6800:4003:c02::8b, ... (140)
4 packets captured, 0 dropped by kernel
```

### Decoding it

| Token | Meaning |
|---|---|
| `57671` / `53561` | Random client source ports |
| `33101+` | Query **transaction ID**; `+` = recursion desired |
| `A?` / `AAAA?` | Asking for IPv4 / IPv6 records, sent as two separate queries |
| `6/0/0` | 6 answer, 0 authority, 0 additional records |
| `(28)` / `(124)` | DNS payload size in bytes |

The response reuses the query's transaction ID (33101 → 33101). That's how a request gets matched to its response. Mismatched or unrequested responses are a sign of DNS spoofing.

![tcpdump DNS capture](screenshots/02-tcpdump-dns-capture.webp)

### DNS round-robin

`nslookup` earlier returned `74.125.200.x`. The tcpdump capture minutes later returned `74.125.68.x`. **The same domain gives different IPs at different times** (round-robin and geo load balancing).

**Investigation rule:** one DNS resolution is a snapshot, not "the domain's IP". During an incident, record **when** a domain resolved and **which resolver** answered, and use passive DNS history for the full picture.

## Key takeaways

1. The VM's MAC, IP range and gateway show it's behind **VirtualBox NAT**.
2. **TTL = 255 is a NAT artefact.** Check the network path before trusting TTL.
3. The DNS resolver was inherited from the host's **VPN**, which bypassed ISP-level DNS filtering.
4. A DNS query and its response are paired by **transaction ID**. `tcpdump -n port 53` is enough to read them.
5. DNS answers rotate, so **timestamp every resolution** in an investigation.

## Next steps

- [ ] Save captures with `tcpdump -w dns.pcap` and analyse them in Wireshark (`dns.flags.rcode != 0` for failed lookups)
- [ ] `dig +trace google.com` to walk root → TLD → authoritative
- [ ] Compare resolvers: `dig @1.1.1.1` vs `dig @8.8.8.8`
- [ ] Switch the VM to **Bridged** mode, rerun `ping`/`traceroute`, and compare the real TTL and hops with the NAT results
