#!/usr/bin/env python3
"""The customer help center (docs/help/), compiled into the Cloud Console (/console/docs/). Every section
in sections.yaml has a folder of pages and every page belongs to a section; front
matter fits search results (title <= 60, description <= 160 characters) with a
unique order and a date; the body starts at H2 because the site shows the title;
links between pages resolve to a page and heading, and external links use https
and never point at the repositories; diagrams are plain SVG files in diagrams/,
shown with an alt text and safe for the site to inline; and the text documents the
product for any customer: Kubernetes rather than the distribution's name, example
domains, and no names or addresses of a particular installation."""
from datetime import date, datetime, timedelta, timezone
import ipaddress
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ElementTree

import yaml

ROOT = Path(__file__).resolve().parents[1]
HELP = ROOT / "docs/help"
FENCE = re.compile(r"^```")
LINK = re.compile(r"(?<!\!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
# Words that belong to one installation, the cluster distribution's name or a
# retired brand; the help center documents the product for any customer.
FORBIDDEN = re.compile(r"\bk3s\b|swirlit\.dev|swirl\.internal|swirl-node-|swirlit-node|Swirl IT\b|chefzaid",
                       re.IGNORECASE)
# Examples may use private and documentation addresses, never a public one.
ADDRESS = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
REPOSITORY_LINK = re.compile(r"gitlab\.swirlit\.dev|github\.com/chefzaid")
SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")
DIAGRAMS = HELP / "diagrams"
# A diagram on a line of its own; the site replaces it with the inlined SVG.
DIAGRAM = re.compile(r'<img src="\.\./diagrams/([a-z0-9-]+)\.svg" alt="([^"<>]{40,})">\Z')
SVG = "{http://www.w3.org/2000/svg}"


def split(path):
    text = path.read_text()
    if not text.startswith("---\n"):
        raise AssertionError(f"{path}: no front matter")
    _, matter, body = text.split("---\n", 2)
    try:
        return yaml.safe_load(matter), body
    except yaml.YAMLError as error:
        raise AssertionError(f"{path}: front matter is not YAML (quote values with ': ')") from error


def prose(body):
    """Body lines outside fenced code blocks."""
    inside = False
    for line in body.splitlines():
        if FENCE.match(line.strip()):
            inside = not inside
            continue
        if not inside:
            yield line


def anchor(heading, seen):
    """Heading ids as the site's Markdown renderer (github-slugger) makes them."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading).replace("`", "")
    slug = re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")
    count = seen.get(slug, 0)
    seen[slug] = count + 1
    return slug if count == 0 else f"{slug}-{count}"


def anchors(body):
    seen = {}
    return {anchor(line.lstrip("#").strip(), seen) for line in prose(body) if re.match(r"#{2,6} ", line)}


class HelpCenter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sections = yaml.safe_load((HELP / "sections.yaml").read_text())
        cls.pages = {path.relative_to(HELP).with_suffix("").as_posix(): split(path)
                     for path in sorted(HELP.glob("*/*.md"))}

    def test_sections_and_folders_match(self):
        ids = [section["id"] for section in self.sections]
        self.assertEqual(len(ids), len(set(ids)))
        for section in self.sections:
            self.assertEqual(set(section), {"id", "title", "description"}, section)
            self.assertRegex(section["id"], SLUG)
        folders = {path.name for path in HELP.iterdir() if path.is_dir()} - {"diagrams"}
        self.assertEqual(folders, set(ids), "every section has a folder and every folder a section")
        for section in ids:
            self.assertTrue(any(page.startswith(section + "/") for page in self.pages), f"{section} has no page")
        self.assertEqual(sorted(path.name for path in HELP.glob("*.md")), ["README.md"])

    def test_front_matter_fits_search_results(self):
        for page, (matter, _) in self.pages.items():
            with self.subTest(page=page):
                self.assertEqual(set(matter), {"title", "description", "order", "updated"})
                self.assertRegex(page.split("/")[1], SLUG)
                self.assertLessEqual(len(matter["title"]), 60)
                self.assertLessEqual(len(matter["description"]), 160)
                self.assertNotIn("Swirl |", matter["title"])
                self.assertIsInstance(matter["order"], int)
                self.assertGreaterEqual(matter["order"], 1)
                self.assertIsInstance(matter["updated"], date)
                self.assertLessEqual(matter["updated"], datetime.now(timezone.utc).date() + timedelta(days=1))
        for section in self.sections:
            orders = [matter["order"] for page, (matter, _) in self.pages.items() if page.startswith(section["id"] + "/")]
            self.assertEqual(len(orders), len(set(orders)), f"{section['id']}: duplicate order")
        titles = [matter["title"] for matter, _ in self.pages.values()]
        self.assertEqual(len(titles), len(set(titles)), "titles are unique")

    def test_the_body_starts_at_h2(self):
        for page, (_, body) in self.pages.items():
            with self.subTest(page=page):
                self.assertFalse([line for line in prose(body) if re.match(r"# ", line)], "the site renders the title as H1")
                self.assertTrue(any(re.match(r"## ", line) for line in prose(body)))

    def test_links_resolve(self):
        targets = {page: anchors(body) for page, (_, body) in self.pages.items()}
        for page, (_, body) in self.pages.items():
            for target in LINK.findall("\n".join(prose(body))):
                with self.subTest(page=page, link=target):
                    self.assertNotRegex(target, REPOSITORY_LINK)
                    if re.match(r"[a-z]+:", target):
                        self.assertTrue(target.startswith("https://") or target.startswith("mailto:"), target)
                        continue
                    path, _, fragment = target.partition("#")
                    if not path:
                        linked = page
                    else:
                        self.assertTrue(path.endswith(".md") and not path.startswith("/"),
                                        "link to the page's .md file, relatively")
                        parts = []
                        for part in (Path(page).parent / path).with_suffix("").as_posix().split("/"):
                            if part == "..":
                                parts.pop()
                            elif part != ".":
                                parts.append(part)
                        linked = "/".join(parts)
                        self.assertIn(linked, targets)
                    if fragment:
                        self.assertIn(fragment, targets[linked])

    def test_diagrams(self):
        used = set()
        for page, (_, body) in self.pages.items():
            for line in prose(body):
                if "<img" not in line:
                    continue
                with self.subTest(page=page, line=line[:80]):
                    match = DIAGRAM.match(line)
                    self.assertIsNotNone(match, 'a diagram is <img src="../diagrams/<name>.svg" alt="..."> on its own line')
                    self.assertTrue((DIAGRAMS / f"{match[1]}.svg").is_file())
                    used.add(match[1])
        files = {path.stem for path in DIAGRAMS.glob("*")}
        self.assertEqual(files, used, "every diagram is an SVG that a page shows")
        for name in sorted(files):
            with self.subTest(diagram=name):
                self.assertRegex(name, SLUG)
                text = (DIAGRAMS / f"{name}.svg").read_text()
                root = ElementTree.fromstring(text)
                self.assertEqual(root.tag, SVG + "svg")
                self.assertIn("viewBox", root.attrib)
                self.assertIsNotNone(root.find(SVG + "title"))
                self.assertEqual(FORBIDDEN.findall(text), [])
                for element in root.iter():
                    tag = element.tag.removeprefix(SVG)
                    # Inlined into pages under a strict content security policy:
                    # no script, no foreign content, no links, no ids, no inline styles.
                    self.assertNotIn(tag, {"script", "foreignObject", "a", "image", "use"})
                    for attribute in element.attrib:
                        name_only = attribute.split("}")[-1]
                        self.assertFalse(name_only.startswith("on") or name_only in {"id", "href", "style"}, attribute)
                    # Colours come from dg-* classes, which the site maps to its theme.
                    if tag in {"rect", "path", "polyline", "line", "circle", "text"}:
                        self.assertNotIn("fill", element.attrib, tag)
                        self.assertNotIn("stroke", element.attrib, tag)

    def test_product_wording_only(self):
        for page, (matter, body) in self.pages.items():
            with self.subTest(page=page):
                text = "\n".join([matter["title"], matter["description"], body])
                self.assertEqual(FORBIDDEN.findall(text), [], "use example.com, Kubernetes and no installation's names")
                public = []
                for match in ADDRESS.findall(text):
                    try:
                        if ipaddress.ip_address(match).is_global:
                            public.append(match)
                    except ValueError:
                        pass
                self.assertEqual(public, [], "examples use private or documentation addresses")


if __name__ == "__main__":
    unittest.main()
