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
- **Cloudflare** sets `origin_post_quantum_encryption` to `preferred`, so origin
  connections open with the post-quantum key share and need no retry
  ([configure-cloudflare.sh](../../scripts/configure-cloudflare.sh) sets and checks it).
- **SSH** accepts only the installed OpenSSH's hybrid key exchanges
  (mlkem768x25519-sha256, sntrup761x25519-sha512 and its `@openssh.com` name);
  hardening stops on an OpenSSH that has none ([host-baseline.sh](../../scripts/lib/host-baseline.sh)).
- **Certificates** cannot be post-quantum yet: the Origin CA issues RSA and ECDSA
  only, the CA/Browser Forum has not admitted ML-DSA to public TLS, and browsers
  trust ML-DSA only for private PKI. Origin certificates become ECDSA P-256: the
  platform's for three years, replacing the RSA-2048 one, and applications' for one
  year at their next renewal. The next platform certificate is then issued under
  whatever post-quantum option exists in 2029.
- **The edge minimum stays TLS 1.2.** The clients left on it cannot do
  post-quantum key exchange either way; `CLOUDFLARE_MIN_TLS_VERSION=1.3` refuses
  them.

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
- Revisit if the lattice attack improves at ring degree 256 or NIST changes its
  guidance (prefer ML-KEM-1024 hybrids), or when Cloudflare or browsers accept
  ML-DSA or Merkle Tree certificates (reissue).
