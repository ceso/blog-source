# tests/test_site.py

import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

SITE = Path(__file__).resolve().parent.parent / "ceso.github.io"
OWN_HOSTS = {"onikenaz.ovh", "ceso.github.io"}
LINKS = {"a": "href", "img": "src", "link": "href"}


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.empty_images = 0
        self.previews = []

    def handle_starttag(self, tag, attributes):
        values = dict(attributes)
        if values.get(LINKS.get(tag)):
            self.links.append(values[LINKS[tag]])
        if tag == "img" and not values.get("src"):
            self.empty_images += 1
        if tag == "meta" and values.get("property") == "og:image":
            self.previews.append(values.get("content") or "")


def parse(page):
    parser = PageParser()
    parser.feed(page.read_text(encoding="utf-8"))
    return parser


def is_published(link, page_url):
    url = urlsplit(urljoin(page_url, link))
    if url.scheme not in ("http", "https") or url.hostname not in OWN_HOSTS:
        return True
    path = SITE / unquote(url.path).lstrip("/")
    return path.is_file() or (path / "index.html").is_file()


class SiteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pages = {page.relative_to(SITE).as_posix(): parse(page) for page in SITE.rglob("*.html")}

    def test_the_homepage_and_the_posts_are_published(self):
        self.assertIn("index.html", self.pages)
        self.assertTrue([name for name in self.pages if name.startswith("posts/20")])

    def test_links_and_images_exist(self):
        for name, page in self.pages.items():
            broken = [link for link in page.links if not is_published(link, f"https://onikenaz.ovh/{name}")]
            with self.subTest(page=name):
                self.assertEqual(broken, [])
                self.assertEqual(page.empty_images, 0)

    def test_link_previews_exist(self):
        for name, page in self.pages.items():
            broken = [link for link in page.previews if not is_published(link, f"https://onikenaz.ovh/{name}")]
            with self.subTest(page=name):
                self.assertEqual(broken, [])


if __name__ == "__main__":
    unittest.main()

# eof
