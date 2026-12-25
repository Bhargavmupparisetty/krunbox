import os
import tempfile
import unittest

from strawberry.tools.crawler import (
    crawl_site,
    normalize_url,
    render_ascii_tree,
    render_markdown_sitemap,
    render_xml_sitemap,
    write_sitemap_artifacts,
)

FAKE_SITE = {
    "https://app.test/": (
        200,
        "https://app.test/",
        "text/html",
        """
        <html>
          <head>
            <title>Home App</title>
            <meta name="description" content="Main landing page">
            <link rel="stylesheet" href="/style.css">
          </head>
          <body>
            <h1>Welcome</h1>
            <a href="/docs/intro.html">Docs Intro</a>
            <a href="/about#team">About Us</a>
            <a href="/missing">Broken Page</a>
            <a href="https://external.example.org/ref">External Ref</a>
          </body>
        </html>
        """,
        12,
        None,
    ),
    "https://app.test/docs/intro.html": (
        200,
        "https://app.test/docs/intro.html",
        "text/html",
        """
        <html>
          <head><title>Docs Intro</title></head>
          <body>
            <h1>Documentation</h1>
            <h2>Getting Started</h2>
            <a href="../">Back Home</a>
            <a href="chapter2.html">Chapter 2</a>
          </body>
        </html>
        """,
        10,
        None,
    ),
    "https://app.test/docs/chapter2.html": (
        200,
        "https://app.test/docs/chapter2.html",
        "text/html",
        """
        <html>
          <head><title>Chapter 2</title></head>
          <body><h1>Deep Dive</h1><a href="/about">About</a></body>
        </html>
        """,
        9,
        None,
    ),
    "https://app.test/about": (
        200,
        "https://app.test/about",
        "text/html",
        """
        <html>
          <head><title>About</title></head>
          <body><h1>About Page</h1><a href="/">Home</a></body>
        </html>
        """,
        8,
        None,
    ),
    "https://app.test/missing": (
        404,
        "https://app.test/missing",
        "",
        "",
        5,
        "HTTP 404 Not Found",
    ),
}


def fake_fetcher(url: str, timeout: float = 15.0):
    return FAKE_SITE.get(url, (404, url, "", "", 5, "HTTP 404 Not Found"))


class TestStrawberryCrawler(unittest.TestCase):
    def test_normalize_url(self):
        self.assertEqual(normalize_url("https://APP.test:443/docs//a#sec"), "https://app.test/docs/a")
        self.assertEqual(normalize_url("http://app.test:80"), "http://app.test/")
        self.assertIsNone(normalize_url("mailto:test@example.com"))
        self.assertIsNone(normalize_url("javascript:void(0)"))

    def test_crawl_builds_complete_graph_backlinks_and_artifacts(self):
        sitemap = crawl_site("https://app.test", max_pages=20, max_depth=4, fetcher=fake_fetcher)
        summary = sitemap["summary"]
        self.assertEqual(summary["pages_crawled"], 5)
        self.assertEqual(summary["external_links"], 1)
        self.assertEqual(summary["broken_links"], 1)
        self.assertEqual(summary["max_depth_reached"], 2)

        by_path = {p["path"]: p for p in sitemap["pages"]}
        self.assertIn("/docs/chapter2.html", by_path["/docs/intro.html"]["outgoing_internal"])
        self.assertIn("/docs/intro.html", by_path["/docs/chapter2.html"]["incoming_from"])
        self.assertIn("/", by_path["/about"]["incoming_from"])
        self.assertIn("/docs/chapter2.html", by_path["/about"]["incoming_from"])

        md = render_markdown_sitemap(sitemap)
        self.assertIn("flowchart LR", md)
        self.assertIn("Broken Links", md)
        xml = render_xml_sitemap(sitemap)
        self.assertIn("<loc>https://app.test/docs/chapter2.html</loc>", xml)
        self.assertNotIn("/missing", xml)

        tree = render_ascii_tree(sitemap)
        self.assertIn("STRAWBERRY SITEMAP", tree)

        with tempfile.TemporaryDirectory() as td:
            paths = write_sitemap_artifacts(sitemap, td)
            for p in paths.values():
                self.assertTrue(os.path.isfile(p))


if __name__ == "__main__":
    unittest.main()
