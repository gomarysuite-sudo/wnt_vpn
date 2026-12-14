# P2P / Torrent Control — mandatory release gate

Status: desired policy API first; enforcement and Master UI are not implemented by this change.

- Administrator MFA/RBAC is required for policy changes. Existing servers default to allow (no silent change to traffic).
- Per-server policy is the first scope. Global, group and user scope require explicit precedence and identity mapping; block wins for conflicting applicable restrictions.
- Desired state is distinct from applied state. Report pending/unsupported/error until authenticated node evidence confirms the exact revision.
- Xray: evaluate native BitTorrent detection and deny routing. WireGuard and AmneziaWG: evaluate server-side classification of decrypted forwarded traffic (nDPI or equivalent) and dedicated nftables enforcement. DNS tracker filtering is supplemental, not sufficient.
- Do not use blanket UDP blocks or fixed torrent ports as the primary mechanism. Encrypted/obfuscated P2P may evade classification; no absolute blocking guarantee.
- Signed, revisioned policy delivery, atomic application, rollback, persistence across reboot, and rejection of stale updates are mandatory. Never modify unrelated firewall rules.
- Aggregate counters only; no payload logging or per-destination browsing history. No client-side override.
- Acceptance: authorized toggle; unauthorized rejection; two-server isolation; actual synthetic legal BitTorrent traffic blocked when enabled and restored when disabled; ordinary HTTPS, DNS, games and voice traffic remain functional; test TCP/UDP and IPv4/IPv6; persistence after reboot; failure and rollback behavior. Use disposable lab only.
- Master UI must display desired and applied status separately. No green enforcement indicator before node confirmation.
