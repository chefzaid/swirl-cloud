# Swirl Cloud help center

The customer help center: human-readable pages for people who evaluate, install,
run and use Swirl Cloud. `scripts/sync-cloud-control-plane-bundle.py` compiles
these files into `ConfigMap/cloud-control-plane-docs` for the built-in offline
Help Center in the Swirl Cloud Web Console (`/console/docs/`), so they are the
only copy: change a page here and the next bundle sync shows it.

The engineering documentation in `docs/` stays the detailed reference for
contributors; a help page explains a task in plain words and links to the
vendor's documentation for standard components.

## Writing a page

- One file per page: `docs/help/<section>/<page>.md`, with sections listed in
  `sections.yaml`. The file name is the page's address.
- Front matter: `title` (at most 60 characters), `description` (at most 160),
  `order` (position in the section) and `updated` (the date you last checked
  the page against the product).
- No H1 in the body (the site shows `title`), sections from `##`.
- Link to other help pages with relative `.md` paths, and to vendor
  documentation with `https://` links. Never link to repository files.
- Diagrams are SVG files in `diagrams/`, shown on a line of their own with
  `<img src="../diagrams/<name>.svg" alt="...">` and an alt text that says
  what the diagram shows. The site inlines them in its own colours: colour
  shapes and text with the `dg-*` classes (each file's `<style>` gives the
  light colours used elsewhere), and use no ids, links, scripts or `style`
  attributes.
- Product wording for any customer: `example.com` domains, no names, addresses
  or decisions of a particular installation, "Kubernetes" for the cluster.

`tests/test-help-center.py` checks these rules.
