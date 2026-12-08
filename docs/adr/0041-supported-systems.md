# ADR 0041: Ubuntu 26.04 on x86_64 Only, Until Another System Passes the Installation Test

- Status: Accepted
- Date: 2026-12-08

## Context

The installer and every server that joins refuse a system outside
`SUPPORTED_SYSTEMS` and `SUPPORTED_ARCHITECTURES` in
[`config/platform.env`](../../config/platform.env) unless
`--allow-untested-system` is passed (the setup hub's **Install anyway**). The list
holds Ubuntu 26.04 on x86_64: the only system an installation has run on.

Debian 13 is the question because several EU providers install it by default and
the scripts use `apt`, systemd, UFW, AppArmor and the same packages. What they
also rely on was written and checked on Ubuntu 26.04 only:

| Part | Ubuntu behaviour the platform relies on |
| --- | --- |
| Reboot evidence | `/var/run/reboot-required`, written by Ubuntu's packaging hooks, feeds `swirl_cloud_reboot_required` and the `reboot-pending` compliance check. |
| Security updates | The `-security` pocket in `apt-get -s dist-upgrade` feeds `security-updates-installed`. |
| Integrity | The AIDE exclusions name Ubuntu's state directories (`ubuntu-advantage`, `update-notifier`). |
| Audit | An auditd exclusion targets Ubuntu 26.04's Rust coreutils `who`. |
| Intrusion prevention | The CrowdSec repository installer is run against Ubuntu's sources. |
| Kubernetes images | GitLab Omnibus is published for amd64 only. |

A part that works differently elsewhere fails quietly, not loudly. If no reboot
flag is written, `reboot-pending` passes while the host runs an old kernel. That
is the kind of pass the compliance catalog must not give (TODO §65).

## Decision

- Ubuntu 26.04 LTS on x86_64 is the only supported system. Debian 13 and other
  architectures are refused unless the operator passes `--allow-untested-system`;
  such an installation is outside support, and its compliance evidence is not
  vouched for.
- A system joins `SUPPORTED_SYSTEMS` when the installation test of TODO §63 has
  passed on it twice from an empty server, and each part in the table above has
  been checked there, with its compliance check turned red once by turning the
  control off (`tests/prometheus/compliance-checks*.yaml` describe how).
- Debian 13 is the first candidate once the installation test exists, or sooner if
  a design partner (TODO §44) can only run Debian.

## Consequences

- An operator whose provider installs Debian by default chooses Ubuntu 26.04 at
  ordering, or installs at their own risk with `--allow-untested-system`.
- The support matrix ([deployment](../deployment.md#support-matrix)) and the
  installer say the same thing, from one list.
- Adding a system is a test run and a line in `config/platform.env`, not a code
  change, unless a part above needs one.
