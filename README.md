# Packet Inspection Scripts: A Practical Python and Wireshark Toolkit

A collection of packet-inspection scripts for **authorized
troubleshooting, network administration, incident response, and
learning**. The examples inspect packet metadata and protocol behavior;
they are not designed to intercept credentials, bypass encryption, or
disrupt networks.

## Contents

1.  [Safety, scope, and setup](#1-safety-scope-and-setup)
2.  [Choosing the right tool](#2-choosing-the-right-tool)
3.  [Reusable setup](#3-reusable-setup)
4.  [Scripts](#4-scripts)
    -   Live packet counter
    -   Protocol and endpoint summary
    -   DNS query monitor
    -   HTTP request metadata monitor
    -   TLS ClientHello / SNI monitor
    -   TCP conversation summary
    -   TCP retransmission heuristic
    -   ICMP activity monitor
    -   ARP inventory and change detector
    -   Port-activity detector
    -   DNS anomaly / tunneling heuristic
    -   IPv4 fragmentation monitor
    -   PCAP filter and export
    -   PCAP time-window report
    -   Suspicious destination report
5.  [Useful Wireshark / TShark
    filters](#5-useful-wireshark--tshark-filters)
6.  [Operational guidance and
    limitations](#6-operational-guidance-and-limitations)

------------------------------------------------------------------------

## 1. Safety, scope, and setup

Only capture traffic on networks and devices you own or are explicitly
authorized to monitor. Packet captures can contain personal data,
business-confidential information, and authentication material. Limit
capture duration, restrict file permissions, protect PCAP files, and
follow applicable privacy and retention rules.

### Install dependencies

Python 3.10+ is recommended.

``` bash
python -m venv .venv

# Linux/macOS
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install scapy
```

For the TShark examples, install **Wireshark** (which includes `tshark`)
and ensure `tshark` is on your PATH.

-   Debian/Ubuntu: `sudo apt install wireshark`
-   Fedora: `sudo dnf install wireshark`
-   macOS: install Wireshark from the official Wireshark download page.
-   Windows: install Wireshark and select the Npcap component if live
    capture is required.

Live capture often requires elevated privileges or capture permissions.
Prefer granting the capture utility the minimum required permission
rather than running an entire analysis environment as administrator.

### Save this collection

Each script below is intended to be saved as its own `.py` file. Most
Scapy examples can also read a saved PCAP file, which is safer and more
reproducible than repeatedly capturing live traffic.

------------------------------------------------------------------------

## 2. Choosing the right tool

  -----------------------------------------------------------------------
  Tool                    Best for                Main advantage
  ----------------------- ----------------------- -----------------------
  Scapy                   Custom Python packet    Flexible packet fields
                          analysis                and protocol layers

  TShark                  Filtering and           Mature Wireshark
                          summarizing PCAPs       dissectors and display
                                                  filters

  Wireshark GUI           Interactive             Stream following,
                          investigation           protocol trees, visual
                                                  timelines

  tcpdump                 Fast capture and simple Lightweight
                          filters                 command-line capture
  -----------------------------------------------------------------------

A **capture filter** limits what is recorded (for example,
`tcp port 443`). A **display filter** limits what is shown during
analysis (for example, `tls.handshake.type == 1`). They use different
syntaxes; do not interchange them.

------------------------------------------------------------------------

## 3. Reusable setup

The scripts use these common imports where needed:

``` python
from collections import Counter, defaultdict
from datetime import datetime, timezone
from scapy.all import (
    sniff, rdpcap, wrpcap, IP, IPv6, TCP, UDP, DNS, DNSQR,
    ICMP, ARP, Ether, Raw
)
```

For scripts that accept an interface, discover interface names first:

``` bash
# Linux
ip link

# macOS
ifconfig

# Windows
ipconfig /all
```

To inspect an existing capture, use a `.pcap` or `.pcapng` file. The
examples use `rdpcap()` for clarity; for very large captures, prefer
Scapy's streaming `PcapReader` or TShark so the entire file is not
loaded into RAM.

------------------------------------------------------------------------

## 4. Scripts

### Script 1 --- Live packet counter

**Purpose:** Count packets by transport protocol and report the busiest
source addresses. This is a lightweight first look at traffic volume.

Save as `live_counter.py`:

``` python
#!/usr/bin/env python3
from collections import Counter
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP

packets_seen = 0
protocols = Counter()
sources = Counter()

def inspect(pkt):
    global packets_seen
    packets_seen += 1

    if IP in pkt:
        sources[pkt[IP].src] += 1
    elif IPv6 in pkt:
        sources[pkt[IPv6].src] += 1

    if TCP in pkt:
        protocols["TCP"] += 1
    elif UDP in pkt:
        protocols["UDP"] += 1
    elif ICMP in pkt:
        protocols["ICMP"] += 1
    else:
        protocols["Other"] += 1

    if packets_seen % 100 == 0:
        print(f"\nPackets: {packets_seen}")
        print("Protocols:", protocols.most_common())
        print("Top sources:", sources.most_common(5))

if __name__ == "__main__":
    print("Capturing 60 seconds; Ctrl+C to stop.")
    try:
        sniff(prn=inspect, store=False, timeout=60)
    except KeyboardInterrupt:
        pass

    print("\nFinal packet count:", packets_seen)
    print("Protocols:", protocols)
    print("Top sources:", sources.most_common(10))
```

**How it works**

-   `sniff()` captures packets. `store=False` prevents Scapy from
    retaining every packet in memory.
-   `prn=inspect` calls the callback once per packet.
-   The script checks IPv4 and IPv6 separately because source addresses
    live in different network-layer headers.
-   The `if/elif` transport checks count a packet in one primary bucket.
    This is a simple overview, not a complete protocol dissection.
-   The timeout bounds the capture. You can change `60` to another
    duration.

**Run:**

``` bash
sudo python live_counter.py
```

On Windows, run from a terminal with the required capture permissions.
Select a specific interface by adding `iface="INTERFACE_NAME"` to
`sniff()`.

------------------------------------------------------------------------

### Script 2 --- Protocol and endpoint summary from a PCAP

**Purpose:** Summarize protocol counts, source/destination IP pairs, and
common destination ports in an existing capture.

Save as `pcap_summary.py`:

``` python
#!/usr/bin/env python3
import argparse
from collections import Counter
from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap", help="Input PCAP/PCAPNG file")
    args = parser.parse_args()

    protocol_counts = Counter()
    conversations = Counter()
    destination_ports = Counter()

    for pkt in rdpcap(args.pcap):
        if IP in pkt:
            src, dst = pkt[IP].src, pkt[IP].dst
        elif IPv6 in pkt:
            src, dst = pkt[IPv6].src, pkt[IPv6].dst
        else:
            continue

        if TCP in pkt:
            proto = "TCP"
            destination_ports[pkt[TCP].dport] += 1
        elif UDP in pkt:
            proto = "UDP"
            destination_ports[pkt[UDP].dport] += 1
        elif ICMP in pkt:
            proto = "ICMP"
        else:
            proto = "Other"

        protocol_counts[proto] += 1
        conversations[(src, dst, proto)] += 1

    print("Protocol counts")
    for name, count in protocol_counts.most_common():
        print(f"  {name:8} {count}")

    print("\nTop directed endpoint pairs")
    for (src, dst, proto), count in conversations.most_common(20):
        print(f"  {src} -> {dst} ({proto}): {count}")

    print("\nTop destination ports")
    for port, count in destination_ports.most_common(20):
        print(f"  {port:5}: {count}")

if __name__ == "__main__":
    main()
```

**How it works**

-   `rdpcap()` reads the capture into a packet list.
-   `Counter` maintains frequency tables without manual dictionary
    bookkeeping.
-   Conversations are **directed**: `A → B` is kept separate from
    `B → A`. This can reveal client-to-server direction, but it does not
    reconstruct application sessions.
-   Destination-port counts are only collected for TCP and UDP. Ports
    are not proof of application identity; services can use non-standard
    ports.

**Run:**

``` bash
python pcap_summary.py sample.pcap
```

------------------------------------------------------------------------

### Script 3 --- DNS query monitor

**Purpose:** Show DNS questions, query types, and the client that asked
them. It does not attempt to decrypt encrypted DNS.

Save as `dns_monitor.py`:

``` python
#!/usr/bin/env python3
from scapy.all import sniff, IP, IPv6, DNS, DNSQR

def show_dns(pkt):
    if DNS not in pkt or DNSQR not in pkt:
        return

    dns = pkt[DNS]
    # QR=0 means query; QR=1 means response.
    if dns.qr != 0:
        return

    if IP in pkt:
        client = pkt[IP].src
    elif IPv6 in pkt:
        client = pkt[IPv6].src
    else:
        client = "unknown"

    qname = pkt[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
    qtype = pkt[DNSQR].qtype
    print(f"{client:39} asks {qname} (QTYPE={qtype})")

if __name__ == "__main__":
    sniff(filter="udp port 53 or tcp port 53",
          prn=show_dns, store=False, timeout=120)
```

**How it works**

-   DNS commonly uses UDP port 53, but TCP port 53 is also used,
    including for large responses and zone transfers.
-   `DNSQR` is the question section. `qname` is decoded defensively
    because packet bytes may not be valid UTF-8.
-   `qr == 0` selects queries, not responses.
-   QTYPE is shown numerically. Common values include 1 (A), 28 (AAAA),
    15 (MX), and 16 (TXT).

**Limitations:** DNS over HTTPS (DoH) and DNS over TLS (DoT) do not
appear as ordinary port-53 DNS messages. A network sensor may see
encrypted connections but not the question names.

------------------------------------------------------------------------

### Script 4 --- HTTP request metadata monitor

**Purpose:** Observe basic HTTP request metadata on unencrypted HTTP
traffic. It prints method, host, and path only; it deliberately avoids
dumping request bodies or authorization headers.

Save as `http_metadata.py`:

``` python
#!/usr/bin/env python3
from scapy.all import sniff, TCP, Raw
import re

REQUEST_LINE = re.compile(rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S+)\s+HTTP/\d(?:\.\d)?")
HOST_LINE = re.compile(rb"(?im)^Host:\s*([^\r\n]+)")

def inspect(pkt):
    if TCP not in pkt or Raw not in pkt:
        return

    data = bytes(pkt[Raw].load)
    match = REQUEST_LINE.search(data)
    if not match:
        return

    method = match.group(1).decode("ascii", errors="replace")
    path = match.group(2).decode("ascii", errors="replace")
    host_match = HOST_LINE.search(data)
    host = host_match.group(1).decode("ascii", errors="replace") if host_match else "(Host absent)"

    print(f"{pkt[IP].src if IP in pkt else '?'} -> "
          f"{pkt[IP].dst if IP in pkt else '?'}  "
          f"{method} {host}{path}")

if __name__ == "__main__":
    # Restrict to the conventional cleartext HTTP port.
    sniff(filter="tcp port 80", prn=inspect, store=False, timeout=120)
```

**How it works**

-   HTTP/1.x requests often begin with a recognizable request line.
-   A regular expression extracts the method and request target.
-   The Host header identifies the requested virtual host in HTTP/1.1.
-   The script inspects individual packets, not reassembled TCP streams.
    A request split across segments may be missed; retransmissions can
    also cause duplicate observations.
-   HTTPS and HTTP/2 over TLS are not readable this way. Do not treat
    encrypted traffic as if it were cleartext HTTP.

**Privacy note:** Even metadata such as hostnames and paths can be
sensitive. Use this only on traffic you are authorized to inspect.

------------------------------------------------------------------------

### Script 5 --- TLS ClientHello and SNI monitor

**Purpose:** Extract a Server Name Indication (SNI) hostname when it is
present in a visible TLS ClientHello. It does not decrypt TLS.

Save as `tls_sni.py`:

``` python
#!/usr/bin/env python3
from scapy.all import sniff, TCP, TLS, TLSClientHello, TLS_Ext_ServerName

def inspect(pkt):
    if TCP not in pkt or TLS not in pkt:
        return

    hello = pkt.getlayer(TLSClientHello)
    if hello is None:
        return

    names = []
    for ext in getattr(hello, "ext", []) or []:
        if isinstance(ext, TLS_Ext_ServerName):
            for server_name in getattr(ext, "servernames", []) or []:
                raw = getattr(server_name, "servername", b"")
                if raw:
                    names.append(raw.decode("utf-8", errors="replace"))

    if names:
        print("TLS ClientHello SNI:", ", ".join(names))
    else:
        print("TLS ClientHello observed; no readable SNI extension")

if __name__ == "__main__":
    # Scapy's TLS dissector availability can vary by version.
    sniff(filter="tcp port 443", prn=inspect, store=False, timeout=120)
```

**How it works and caveats**

-   A TLS ClientHello is part of the handshake that begins a typical TLS
    connection.
-   SNI can reveal the hostname a client is attempting to reach, but it
    is not the page path or the encrypted content.
-   Scapy's TLS layer availability and field names can vary across
    releases. If this script does not dissect your capture, use the
    TShark command below.
-   TLS 1.3 encrypts most handshake messages after ServerHello, but the
    initial ClientHello is generally visible in traditional TLS.
    Encrypted ClientHello (ECH), where deployed, can conceal the true
    server name.
-   QUIC uses UDP and has different dissection behavior; this TCP-only
    example does not inspect QUIC.

**TShark alternative:**

``` bash
tshark -r sample.pcap -Y "tls.handshake.type == 1" \
  -T fields -e frame.number -e ip.src -e ip.dst -e tls.handshake.extensions_server_name
```

------------------------------------------------------------------------

### Script 6 --- TCP conversation summary

**Purpose:** Group packets by a bidirectional TCP 5-tuple and report
packet counts and observed payload bytes.

Save as `tcp_conversations.py`:

``` python
#!/usr/bin/env python3
import argparse
from collections import defaultdict
from scapy.all import rdpcap, IP, IPv6, TCP

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    args = parser.parse_args()

    stats = defaultdict(lambda: {"packets": 0, "payload_bytes": 0})

    for pkt in rdpcap(args.pcap):
        if TCP not in pkt:
            continue

        tcp = pkt[TCP]
        if IP in pkt:
            a, b = pkt[IP].src, pkt[IP].dst
        elif IPv6 in pkt:
            a, b = pkt[IPv6].src, pkt[IPv6].dst
        else:
            continue

        left = (a, int(tcp.sport))
        right = (b, int(tcp.dport))
        # Sort endpoints so both directions map to the same conversation.
        endpoints = tuple(sorted((left, right)))
        key = endpoints

        stats[key]["packets"] += 1
        stats[key]["payload_bytes"] += len(bytes(tcp.payload))

    for (left, right), values in sorted(
        stats.items(), key=lambda item: item[1]["packets"], reverse=True
    ):
        print(f"{left[0]}:{left[1]} <-> {right[0]}:{right[1]} "
              f"packets={values['packets']} "
              f"observed_payload_bytes={values['payload_bytes']}")

if __name__ == "__main__":
    main()
```

**How it works**

-   A TCP conversation is identified by the two endpoint IP/port pairs.
-   Sorting the endpoint tuples makes both directions share one key.
-   `len(bytes(tcp.payload))` measures payload carried in the captured
    segment, not application bytes after stream reassembly.
-   Retransmissions are counted again. This is an observed-wire summary,
    not an exact application transfer-size report.

**Run:**

``` bash
python tcp_conversations.py sample.pcap
```

------------------------------------------------------------------------

### Script 7 --- TCP retransmission heuristic

**Purpose:** Flag repeated TCP sequence numbers for the same flow as a
simple retransmission indicator.

Save as `tcp_retransmissions.py`:

``` python
#!/usr/bin/env python3
import argparse
from collections import defaultdict, Counter
from scapy.all import rdpcap, IP, IPv6, TCP

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    args = parser.parse_args()

    seen = defaultdict(Counter)

    for pkt in rdpcap(args.pcap):
        if TCP not in pkt:
            continue
        tcp = pkt[TCP]

        if IP in pkt:
            src, dst = pkt[IP].src, pkt[IP].dst
        elif IPv6 in pkt:
            src, dst = pkt[IPv6].src, pkt[IPv6].dst
        else:
            continue

        flow = (src, int(tcp.sport), dst, int(tcp.dport))
        seq_key = (int(tcp.seq), len(bytes(tcp.payload)), int(tcp.flags))
        seen[flow][seq_key] += 1

    for flow, observations in seen.items():
        repeats = [(key, count) for key, count in observations.items() if count > 1]
        for (seq, payload_len, flags), count in repeats:
            print(f"{flow}: repeated seq={seq}, payload={payload_len}, "
                  f"flags={flags}, observations={count}")

if __name__ == "__main__":
    main()
```

**Interpretation**

Repeated sequence/payload/flag combinations can indicate retransmission,
but this is only a heuristic. Duplicate packets can be caused by
capture-point mirroring, packet duplication, or artifacts in the
capture. A true TCP retransmission analysis should consider
sequence-number ranges, acknowledgments, timing, window behavior, and
stream reassembly. Wireshark's TCP analysis flags are more
sophisticated.

------------------------------------------------------------------------

### Script 8 --- ICMP activity monitor

**Purpose:** Summarize ICMP message types and codes in a PCAP. Useful
for troubleshooting reachability and path-MTU symptoms.

Save as `icmp_report.py`:

``` python
#!/usr/bin/env python3
import argparse
from collections import Counter
from scapy.all import rdpcap, IP, ICMP

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    args = parser.parse_args()

    counts = Counter()
    for pkt in rdpcap(args.pcap):
        if IP in pkt and ICMP in pkt:
            icmp = pkt[ICMP]
            counts[(int(icmp.type), int(icmp.code))] += 1

    print("ICMP type/code counts")
    for (kind, code), count in counts.most_common():
        print(f"type={kind:3} code={code:3}: {count}")

if __name__ == "__main__":
    main()
```

**Useful ICMPv4 types**

-   Type 0: Echo Reply
-   Type 3: Destination Unreachable
-   Type 8: Echo Request
-   Type 11: Time Exceeded

ICMPv6 has a different type registry and is not included in this
IPv4-only report.

------------------------------------------------------------------------

### Script 9 --- ARP inventory and change detector

**Purpose:** Build an IP-to-MAC observation table from ARP packets and
flag when the same IPv4 address is associated with more than one MAC
address in the capture.

Save as `arp_inventory.py`:

``` python
#!/usr/bin/env python3
import argparse
from collections import defaultdict
from scapy.all import rdpcap, ARP

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    args = parser.parse_args()

    observed = defaultdict(set)

    for pkt in rdpcap(args.pcap):
        if ARP not in pkt:
            continue
        arp = pkt[ARP]
        if arp.psrc and arp.hwsrc:
            observed[str(arp.psrc)].add(str(arp.hwsrc).lower())

    for ip, macs in sorted(observed.items()):
        print(f"{ip:15} -> {', '.join(sorted(macs))}")
        if len(macs) > 1:
            print("  REVIEW: multiple MAC addresses observed for this IP")

if __name__ == "__main__":
    main()
```

**Interpretation**

Multiple MAC addresses for one IP can be caused by legitimate failover,
virtual IPs, proxy ARP, interface changes, or duplicated address
configuration. It can also be a sign worth investigating. The script
does not prove ARP spoofing; correlate timestamps, switch-port data,
DHCP leases, and known network design.

------------------------------------------------------------------------

### Script 10 --- Port-activity detector

**Purpose:** Identify sources contacting many distinct destination ports
on the same host within a PCAP. This is a triage heuristic for unusual
connection patterns, not a definitive port-scan detector.

Save as `port_activity.py`:

``` python
#!/usr/bin/env python3
import argparse
from collections import defaultdict
from scapy.all import rdpcap, IP, TCP, UDP

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    parser.add_argument("--threshold", type=int, default=20,
                        help="Distinct destination ports that trigger a review")
    args = parser.parse_args()

    ports_by_pair = defaultdict(set)

    for pkt in rdpcap(args.pcap):
        if IP not in pkt:
            continue

        if TCP in pkt:
            proto, port = "TCP", int(pkt[TCP].dport)
        elif UDP in pkt:
            proto, port = "UDP", int(pkt[UDP].dport)
        else:
            continue

        key = (pkt[IP].src, pkt[IP].dst, proto)
        ports_by_pair[key].add(port)

    for (src, dst, proto), ports in sorted(
        ports_by_pair.items(), key=lambda item: len(item[1]), reverse=True
    ):
        if len(ports) >= args.threshold:
            sample = sorted(ports)[:30]
            print(f"REVIEW {src} -> {dst} {proto}: "
                  f"{len(ports)} distinct destination ports; sample={sample}")

if __name__ == "__main__":
    main()
```

**How to interpret it**

-   A high number of distinct destination ports can be consistent with
    port scanning.
-   It can also be caused by load balancers, service discovery,
    monitoring, or applications that use many ports.
-   This script groups an entire capture and does not apply a time
    window. For production detection, use time-bucketed counts, SYN/ACK
    outcomes, allowlists, and a known baseline.

------------------------------------------------------------------------

### Script 11 --- DNS anomaly / tunneling heuristic

**Purpose:** Find unusually long DNS labels and high query-name
diversity by client. These characteristics can occur in DNS tunneling,
but also in CDNs, tracking systems, security products, and legitimate
dynamic DNS.

Save as `dns_anomaly.py`:

``` python
#!/usr/bin/env python3
import argparse
from collections import Counter
from scapy.all import rdpcap, IP, IPv6, DNS, DNSQR

def client_ip(pkt):
    if IP in pkt:
        return pkt[IP].src
    if IPv6 in pkt:
        return pkt[IPv6].src
    return "unknown"

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    parser.add_argument("--label-length", type=int, default=45)
    args = parser.parse_args()

    query_counts = Counter()
    unique_names = {}
    long_labels = []

    for pkt in rdpcap(args.pcap):
        if DNS not in pkt or DNSQR not in pkt or pkt[DNS].qr != 0:
            continue

        client = client_ip(pkt)
        name = pkt[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
        query_counts[client] += 1
        unique_names.setdefault(client, set()).add(name)

        for label in name.split("."):
            if len(label) >= args.label_length:
                long_labels.append((client, name, len(label)))
                break

    print("Clients with most DNS queries")
    for client, count in query_counts.most_common(20):
        print(f"{client:39} queries={count:6} unique_names={len(unique_names[client])}")

    print("\nLong-label observations")
    for client, name, length in long_labels[:100]:
        print(f"{client} label_length={length} qname={name}")

if __name__ == "__main__":
    main()
```

**Why these signals matter**

-   Tunneling can encode data into subdomain labels, producing long or
    high-entropy-looking names.
-   Many unique names from one client can be a useful clue.
-   Length alone is not enough. Validate the queried domain, client
    process, frequency over time, DNS response codes, and organizational
    baseline.
-   This example does not calculate entropy or label a host as
    malicious. It only surfaces candidates for analyst review.

------------------------------------------------------------------------

### Script 12 --- IPv4 fragmentation monitor

**Purpose:** Report IPv4 packets that are fragmented, using the fragment
offset and More Fragments flag.

Save as `ipv4_fragments.py`:

``` python
#!/usr/bin/env python3
import argparse
from collections import Counter
from scapy.all import rdpcap, IP

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    args = parser.parse_args()

    fragmented = []
    counts = Counter()

    for pkt in rdpcap(args.pcap):
        if IP not in pkt:
            continue
        ip = pkt[IP]
        if int(ip.frag) > 0 or int(ip.flags.MF) == 1:
            fragmented.append((ip.src, ip.dst, int(ip.id),
                               int(ip.frag), int(ip.flags.MF), len(pkt)))
            counts[(ip.src, ip.dst)] += 1

    print("Fragment observations:")
    for item in fragmented:
        src, dst, ident, offset, more, size = item
        print(f"{src} -> {dst} id={ident} offset={offset} "
              f"more_fragments={more} frame_bytes={size}")

    print("\nFragmented packet counts by endpoint pair:")
    for pair, count in counts.most_common():
        print(pair, count)

if __name__ == "__main__":
    main()
```

**How it works**

-   A non-zero fragment offset or the More Fragments (MF) flag indicates
    fragmentation.
-   The IPv4 identification field helps associate fragments, but a
    robust reassembler also needs protocol, endpoints, timing, and
    fragment-offset handling.
-   Fragmentation is not inherently malicious. It may indicate path-MTU
    issues, tunnels, or normal network behavior.

------------------------------------------------------------------------

### Script 13 --- Filter a PCAP and export matching packets

**Purpose:** Keep only packets matching a Scapy BPF capture filter, such
as TCP port 443, and write them to a new PCAP.

Save as `filter_pcap.py`:

``` python
#!/usr/bin/env python3
import argparse
from scapy.all import sniff, wrpcap

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", help="Interface name or capture source is not used here")
    parser.add_argument("output", help="Output PCAP path")
    parser.add_argument("--filter", default="tcp port 443",
                        help="BPF filter expression")
    args = parser.parse_args()

    # offline=True reads the file named by offline, not a live interface.
    packets = sniff(offline=args.input, filter=args.filter, store=True)
    wrpcap(args.output, packets)
    print(f"Wrote {len(packets)} packets to {args.output}")

if __name__ == "__main__":
    main()
```

**Run:**

``` bash
python filter_pcap.py input.pcap tls_only.pcap --filter "tcp port 443"
```

**Important:** The `--filter` expression here is a BPF capture filter.
Examples include `host 192.0.2.10`, `udp port 53`, and
`net 192.0.2.0/24`. Check the syntax supported by your libpcap/Npcap
installation.

------------------------------------------------------------------------

### Script 14 --- PCAP time-window report

**Purpose:** Count packets in fixed time buckets, useful for identifying
bursts or quiet periods.

Save as `pcap_timeline.py`:

``` python
#!/usr/bin/env python3
import argparse
from collections import Counter
from datetime import datetime, timezone
from scapy.utils import PcapReader

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    parser.add_argument("--seconds", type=int, default=10,
                        help="Bucket width in seconds")
    args = parser.parse_args()

    if args.seconds < 1:
        parser.error("--seconds must be at least 1")

    buckets = Counter()
    first_time = None

    with PcapReader(args.pcap) as reader:
        for pkt in reader:
            ts = float(pkt.time)
            if first_time is None:
                first_time = ts
            bucket = int((ts - first_time) // args.seconds)
            buckets[bucket] += 1

    if first_time is None:
        print("No packets found.")
        return

    for bucket, count in sorted(buckets.items()):
        timestamp = datetime.fromtimestamp(
            first_time + bucket * args.seconds, tz=timezone.utc
        )
        print(f"{timestamp.isoformat()}  packets={count}")

if __name__ == "__main__":
    main()
```

**How it works**

-   `PcapReader` streams packets instead of loading the entire capture
    into memory.
-   The first packet timestamp defines bucket zero.
-   Output timestamps are UTC to avoid ambiguity across daylight-saving
    changes and systems in different time zones.
-   Packet counts are not byte counts. For bandwidth analysis, sum
    captured frame lengths and account for capture truncation.

------------------------------------------------------------------------

### Script 15 --- Frequent external destination report

**Purpose:** Rank destination IPs that appear in a capture, excluding
private, loopback, link-local, and reserved address ranges. This is a
triage list, not a reputation verdict.

Save as `external_destinations.py`:

``` python
#!/usr/bin/env python3
import argparse
import ipaddress
from collections import Counter
from scapy.all import rdpcap, IP, IPv6

def is_public_address(value):
    try:
        address = ipaddress.ip_address(value)
        return address.is_global
    except ValueError:
        return False

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap")
    args = parser.parse_args()

    destinations = Counter()
    for pkt in rdpcap(args.pcap):
        if IP in pkt:
            dst = pkt[IP].dst
        elif IPv6 in pkt:
            dst = pkt[IPv6].dst
        else:
            continue

        if is_public_address(dst):
            destinations[dst] += 1

    print("Most frequently observed globally routable destinations:")
    for address, count in destinations.most_common(50):
        print(f"{address:40} packets={count}")

if __name__ == "__main__":
    main()
```

**Interpretation**

-   `ipaddress.is_global` is a standards-oriented address
    classification, not a threat-intelligence lookup.
-   Popular cloud, CDN, software-update, and hosting addresses may
    appear frequently.
-   Correlate destination IPs with DNS, TLS SNI (when visible), asset
    inventory, proxy logs, and approved threat-intelligence sources
    before escalating.

------------------------------------------------------------------------

## 5. Useful Wireshark / TShark filters

These are **Wireshark display filters**, not BPF capture filters.

  --------------------------------------------------------------------------------
  Goal                                Display filter
  ----------------------------------- --------------------------------------------
  DNS packets                         `dns`

  DNS queries only                    `dns.flags.response == 0`

  TCP SYN packets                     `tcp.flags.syn == 1 && tcp.flags.ack == 0`

  TCP resets                          `tcp.flags.reset == 1`

  TCP retransmissions (Wireshark      `tcp.analysis.retransmission`
  analysis)                           

  TLS ClientHello                     `tls.handshake.type == 1`

  HTTP requests                       `http.request`

  ICMP                                `icmp`

  IPv4 fragments                      `ip.flags.mf == 1 || ip.frag_offset > 0`

  Traffic involving a host            `ip.addr == 192.0.2.10`

  Destination port 443                `tcp.dstport == 443`

  Large frames                        `frame.len > 1400`
  --------------------------------------------------------------------------------

Useful TShark commands:

``` bash
# Print a concise packet summary
tshark -r sample.pcap

# Show DNS questions and endpoints
tshark -r sample.pcap -Y "dns.flags.response == 0" \
  -T fields -e frame.time -e ip.src -e ipv6.src -e dns.qry.name

# Count packets by protocol
tshark -r sample.pcap -q -z io,phs

# Show TCP retransmission analysis events
tshark -r sample.pcap -Y "tcp.analysis.retransmission"

# Export selected packets to another capture
tshark -r sample.pcap -Y "dns" -w dns_only.pcap
```

For a live capture with TShark, specify the interface and a capture
filter:

``` bash
tshark -i INTERFACE_NAME -f "udp port 53"
```

------------------------------------------------------------------------

## 6. Operational guidance and limitations

### A practical investigation sequence

1.  **Preserve the original capture.** Work on a copy and record its
    hash and acquisition details.
2.  **Establish scope.** Note capture point, interface, time zone,
    duration, snap length, and known blind spots.
3.  **Build a baseline.** Start with protocol counts, endpoints, DNS,
    and TCP conversations.
4.  **Investigate anomalies.** Use the retransmission, port-activity,
    ARP, DNS-label, and fragmentation scripts as leads.
5.  **Correlate.** Compare findings with endpoint logs, DNS resolver
    logs, firewall records, DHCP leases, proxy logs, and network
    diagrams.
6.  **Document uncertainty.** Distinguish observed facts from
    hypotheses. A heuristic flag is not proof of compromise.
7.  **Protect evidence.** Restrict access to captures and reports;
    redact sensitive fields before sharing.

### Common pitfalls

-   **Encryption:** Packet inspection usually reveals metadata, not
    HTTPS application content. Do not assume a TLS capture contains
    readable HTTP.
-   **Capture location:** A host capture, switch mirror, firewall
    capture, and wireless monitor capture can show different traffic.
-   **Packet loss:** A busy capture host or undersized buffer can drop
    packets and distort conclusions.
-   **Offload effects:** NIC checksum offload, segmentation offload, and
    receive coalescing can make host captures look unusual.
-   **Fragmentation and reassembly:** Individual packets may not contain
    complete transport or application messages.
-   **Clock accuracy:** Correlating events across devices requires
    synchronized clocks and explicit time zones.
-   **IPv6:** Some examples are IPv4-only or only partially support
    IPv6. Verify protocol coverage before treating a report as complete.
-   **Heuristics:** High port counts, long DNS labels, repeated TCP
    sequence numbers, or multiple ARP mappings are investigation
    leads---not standalone proof of malicious activity.

### Troubleshooting

**`PermissionError` or capture permission errors**

Use the operating system's supported packet-capture permissions or run
the smallest required capture command with elevated privileges. Do not
grant broad administrator access unnecessarily.

**`No module named scapy`**

Activate the virtual environment and run:

``` bash
python -m pip install scapy
```

**No packets appear**

-   Confirm the selected interface is correct.
-   Check whether traffic actually traverses that interface.
-   Verify the BPF filter is not too restrictive.
-   Confirm capture permissions.
-   Remember that encrypted DNS and other encrypted protocols will not
    decode as ordinary DNS or HTTP.

**TLS SNI script does not work**

Use a current Scapy version or the TShark alternative. SNI may be
absent, hidden by ECH, or unavailable because the capture begins after
the handshake.

**Large PCAP causes memory pressure**

Use `PcapReader` or TShark streaming workflows rather than `rdpcap()`.
Split very large captures into manageable time windows.

------------------------------------------------------------------------

## Final note

These scripts are starting points for defensive visibility and
troubleshooting. Validate their output against protocol specifications
and a trusted analyzer such as Wireshark before using results in an
incident report or operational decision.
