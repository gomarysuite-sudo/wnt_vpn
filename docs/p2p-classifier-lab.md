# P2P classification: current laboratory contract

The reference TCP prefix classifier recognizes a complete cleartext BEP 3 handshake at stream offset zero. It is not nDPI, does not reassemble packets, does not set conntrack marks and does not run on a live VPS. Unknown or encrypted traffic is not classified as BitTorrent.

The existing nftables candidate drops forwarded packets only when the reserved conntrack bit 0x40000000 has been set by a trusted local classifier. Do not equate rule installation or a synthetic mark with detection. Before production, select and pin a classifier implementation, prove bounded stream tracking and mark ownership, preserve all other mark bits, exercise both directions and IPv4/IPv6, and verify allow/block/allow-again with real synthetic peer traffic and ordinary traffic on identical ports. UDP/DHT and encrypted traffic require separate assessment. No payload logs.

The initial nftables executor is restricted to a loopback-only namespace and cannot exercise forwarding. A separate disposable multi-namespace forwarding lab is required, with no default external route. Do not relax the current guard to deploy it on a live VPS.
