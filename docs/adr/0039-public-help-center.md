# ADR 0039: A Public Help Center Written Here, Rendered by the Website

- Status: Accepted
- Date: 2026-12-06

## Context

The documentation in `docs/` is the engineering reference: complete, dense, and
written for contributors and operators of this repository, with script names,
decisions and the state of one installation. People who evaluate, install or
run Swirl Cloud need a help center they can read on the web: what the product
is, how to install it and move into it, how to use and operate it. Swirl Cloud
is built from standard components, so most of what they need is the vendor's
own documentation; the help center has to say what Swirl Cloud adds, and
explain its own installation and migration procedures in detail.

The company website (`swirl-website`, Astro) already presents Swirl Cloud.
Writing the help center there would leave two copies of the same facts in two
repositories, and the platform's changes would not update it.

## Decision

The owner's choice (2026-12-06): the help center is Markdown in this
repository, in `help/<section>/<page>.md` with the sections in
`help/sections.yaml`, and the website renders those same files at
`/en/swirl-cloud/docs/`, fetching `help/` from this public repository when it
is built. Neither repository keeps another copy.

- Pages are task-oriented and written for any customer: `example.com`
  domains, no names or decisions of a particular installation, "Kubernetes"
  for the cluster. Standard components get a short description of their role
  and a link to their vendor's documentation; Swirl-specific behaviour is
  described in full, and `reference/customizations.md` lists it per component.
- `tests/test-help-center.py` checks the front matter, links between pages and
  to headings, https vendor links, and the product wording.
- English first; a French version is a later step.

## Consequences

- A change that alters what a help page says updates the page in the same
  commit, like `docs/`; the website shows it with its next release.
- The website build depends on this repository being reachable and public;
  `SWIRL_CLOUD_HELP_DIR` lets it build from a local copy.
- `docs/` stays the detailed reference. Help pages summarize it and do not link
  to repository files, which readers of the website cannot be assumed to see.

## Amendment (2026-12-30)

After `swirl-website` retired its build-time fetch of `/en/swirl-cloud/docs/`
(2026-12-29) in favor of the offline Help Center inside the Swirl Cloud Web
Console (`/console/docs/`), `help/` moved to `docs/help/` so all repository
documentation lives under `docs/` while keeping the exact section structure,
product-wording rules, and `tests/test-help-center.py` checks intact.
