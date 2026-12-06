# ADR 0038: Post-Quantum Key Exchange on Every Hop the Platform Controls

- Status: Accepted
- Date: 2026-12-06

## Context

Two disclosures in the week before this decision:

- 2026-11-30: Anthropic published four lattice papers. The first gives a
  quasi-polynomial quantum algorithm for module-lattice problems, the family under
  ML-KEM and ML-DSA. The authors and the CIRG review find it far from practical at
  the standard parameters (ring degree 256), but it lowers long-term confidence in
  structured lattices; the cost grows steeply with the module rank, so ML-KEM-1024
  keeps the widest margin.
- 2026-12-02: NSA, CISA and the National Cyber Director said frontier AI companies
  had disclosed discoveries that "impact the security of some cryptography
  currently in use", without naming algorithms, and NSA told national-security
  systems to move to post-quantum cryptography now. Cloudflare's CEO advised
  treating RSA and elliptic-curve systems as potentially vulnerable.

What an attacker can use today is recorded traffic decrypted later, which depends
on the key exchange. Certificates and other signatures only matter while a
connection is made, so a future break cannot be applied to recordings.

State on 2026-12-06:

| Hop | Found |
| --- | --- |
| Browser to Cloudflare | Cloudflare offers X25519MLKEM768 to every client that supports it. Over seven days 180 of 567,000 TLS requests used TLS 1.2 (crawlers and old user agents). |
| Cloudflare to Traefik | The zone's `origin_post_quantum_encryption` was `supported`: Cloudflare sent a classical key share and Traefik (Go 1.27) asked for X25519MLKEM768 with a HelloRetryRequest. In 15 minutes all 71 handshakes were X25519MLKEM768, 62 after that retry, and every client hello offered it (the application zone's already led with it). Traefik also accepted X25519, the NIST curves and TLS 1.2 with CBC suites. |
| SSH to the node | OpenSSH 10.2 lists mlkem768x25519 first, but the client chooses: the administrator's MobaXterm (MoTTY 0.85) puts curve25519 first, so password logins used a classical key exchange. |
| Kubernetes API | Private network only; Go's default gives X25519MLKEM768. |
| Origin certificate | Cloudflare Origin CA, RSA-2048, valid until 2041. |

## Decision

- **Traefik** accepts TLS 1.3 only, with the hybrid groups X25519MLKEM768,
  SecP256r1MLKEM768 and SecP384r1MLKEM1024 ([traefik-values.yaml](../../config/traefik-values.yaml)).
  A hybrid holds while either half holds: the lattice half against a quantum
  computer, the elliptic-curve half against a lattice break. Go ignores the list's
  order and prefers X25519MLKEM768, which is what Cloudflare and cloudflared send.
- **Cloudflare** chooses the origin key share by its automatic key exchange (on by
  default, all plans): a scan about once a month learns the origin's preference
  and Cloudflare then sends X25519MLKEM768 first, as it already does for the
  application zone. Until then Traefik asks for it with a HelloRetryRequest, one
  extra round trip per new origin connection. The deprecated
  `origin_post_quantum_encryption` value stays at `supported`: `preferred` made
  Cloudflare lead with the obsolete X25519Kyber768Draft00, which Go no longer
  offers (seen live on 2026-12-06). The `pqh` compliance requirement is not set:
  the origin already refuses classical groups, and it would also bind the zone's
  Workers' outbound `fetch()` calls.
- **SSH** on internet-facing control planes accepts only the installed OpenSSH's
  hybrid key exchanges (mlkem768x25519-sha256, sntrup761x25519-sha512 and its
  `@openssh.com` name); hardening stops on an OpenSSH that has none
  ([host-baseline.sh](../../scripts/lib/host-baseline.sh)). Between nodes, on the
  private network, OpenSSH 10 picks mlkem768x25519-sha256 by default.
  *Amended 2026-12-06 after the administrator was locked out:* Fail2ban's
  aggressive SSH filter and CrowdSec's SSH parser counted a client that could
  not agree on key exchange as a failed login, so the administrator's own
  connections that lacked a hybrid banned their address (24 hours, doubling, and 7
  days). Negotiation failures no longer count toward a ban: they carry no
  password. `SSH_CLASSICAL_KEX_FALLBACK=true` (`configure-node-security.sh`)
  also admits curve25519 after the hybrids for a client that has none; a rerun
  without it keeps the server's current choice.
- **Certificates** stay classical for now. Browsers see Cloudflare's edge
  certificate, and the CA/Browser Forum has not admitted ML-DSA to public TLS.
  The Origin CA issues RSA and ECDSA only. Cloudflare does validate an ML-DSA
  origin certificate from a private CA in a Custom Origin Trust Store, and Traefik
  (Go 1.27) can serve one, but that store needs the paid Advanced Certificate
  Manager on the zone (now on the Free plan) and replaces the zone's default
  trusted CAs: an owner decision (TODO Needs Input). Origin certificates become
  ECDSA P-256: the platform's for three years, replacing the RSA-2048 one, and
  applications' for one year at their next renewal.
- **The edge minimum is TLS 1.3** (owner's decision, 2026-12-06), so every
  visitor's connection can carry the hybrid key exchange. Over seven days the TLS
  1.2 clients were years-old Chrome user agents, WordPress and Jetpack probes
  (the site is not WordPress) and the MJ12bot crawler; no search engine or
  link-preview bot. `CLOUDFLARE_MIN_TLS_VERSION=1.2` admits them again.

## Consequences

- A client without hybrid key exchange cannot reach the origin or log in over SSH:
  OpenSSH before 8.5 or PuTTY before 0.78. Cloudflare and cloudflared (Go defaults,
  post-quantum preferred) are unaffected; nothing else connects to the origin.
- [cloudflare-origin-ca.pem](../../config/cloudflare-origin-ca.pem) adds Cloudflare's
  Origin ECC root, which signs ECDSA origin certificates, beside the RSA one.
  Tools that reach Traefik directly need OpenSSL 3.5 or later (Ubuntu 26.04, the
  Python Alpine image of the route checks).
- The platform origin certificate now expires: `TLSCertificateExpiringSoon` warns
  14 days ahead, and `configure-cloudflare.sh` reissues it when under 30 days
  remain. This replaces ADR 0009's reason for 15-year certificates.
- Signatures stay classical until vendors ship replacements: certificates, SSH
  host keys, DNSSEC (ECDSA P-256), Keycloak and Access tokens. They cannot be
  recorded and broken later; replace them when post-quantum options exist.
- Data at rest is encrypted with symmetric keys (K3s secrets, Vault, restic: AES-256)
  and is not affected.
- The superseded RSA origin certificate was revoked on 2026-12-06, once no Secret,
  ConfigMap or environment held a copy; a restore from an older backup brings it
  back, and `configure-cloudflare.sh` then replaces it (it reissues anything but
  ECDSA).
- Revisit if the lattice attack improves at ring degree 256 or NIST changes its
  guidance (prefer ML-KEM-1024 hybrids), when the Origin CA issues ML-DSA, or when
  browsers accept ML-DSA or Merkle Tree certificates: Let's Encrypt aims to issue
  ML-DSA Merkle Tree Certificates for free from early February 2027 (TODO §7).
