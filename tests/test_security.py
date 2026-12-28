"""Security regression tests for the seo-geo-audit scripts (stdlib only, offline).

Run from the repository root:
    python -I -m unittest discover -s tests -v
"""

import os
import re
import sys
import time
import unittest

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "seo-geo-audit", "scripts")
sys.path.insert(0, os.path.abspath(SCRIPTS))

import benchmark  # noqa: E402
import collect  # noqa: E402
import compare  # noqa: E402
import extras  # noqa: E402
import gaps  # noqa: E402
import gsc  # noqa: E402
import netsafe  # noqa: E402
import psi  # noqa: E402
import render_report  # noqa: E402

FAST = 5.0  # seconds; the vulnerable versions took minutes on these inputs


def timed(fn, *args):
    start = time.monotonic()
    result = fn(*args)
    return result, time.monotonic() - start


def raw_html_outside_code(md: str) -> bool:
    """Minimal CommonMark inline scan: is there a raw '<' outside code spans?"""
    i, n = 0, len(md)
    while i < n:
        c = md[i]
        if c == "\\" and i + 1 < n:
            i += 2
            continue
        if c == "`":
            j = i
            while j < n and md[j] == "`":
                j += 1
            run, k, close = j - i, j, None
            while k < n:
                if md[k] == "`":
                    m = k
                    while m < n and md[m] == "`":
                        m += 1
                    if m - k == run:
                        close = m
                        break
                    k = m
                else:
                    k += 1
            i = close if close is not None else j
            continue
        if c == "<":
            return True
        i += 1
    return False


class SSRFTests(unittest.TestCase):
    def test_ipv4_embedded_in_ipv6_is_checked(self):
        blocked = [
            "64:ff9b::7f00:1",        # NAT64 -> 127.0.0.1
            "64:ff9b::a9fe:a9fe",     # NAT64 -> 169.254.169.254 (cloud metadata)
            "64:ff9b::a00:1",         # NAT64 -> 10.0.0.1
            "::127.0.0.1",            # IPv4-compatible
            "::ffff:127.0.0.1",       # IPv4-mapped
            "2002:7f00:1::",          # 6to4 -> 127.0.0.1
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # Teredo
            "64:ff9b:1::1",           # local-use NAT64
        ]
        for addr in blocked:
            with self.subTest(addr=addr):
                self.assertFalse(netsafe._is_public_ip(addr))

    def test_private_and_special_addresses_blocked(self):
        for addr in ("127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.0.1", "169.254.169.254",
                     "100.64.0.1", "0.0.0.0", "::1", "fe80::1%eth0", "fd00::1", "224.0.0.1"):
            with self.subTest(addr=addr):
                self.assertFalse(netsafe._is_public_ip(addr))

    def test_public_addresses_allowed(self):
        for addr in ("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "64:ff9b::808:808"):
            with self.subTest(addr=addr):
                self.assertTrue(netsafe._is_public_ip(addr))

    def test_url_validation(self):
        for url in ("file:///etc/passwd", "http://user:pw@example.com/", "http://example.com:8080/",
                    "gopher://example.com/", "http://exa mple.com/"):
            with self.subTest(url=url):
                with self.assertRaises(netsafe.UnsafeURLError):
                    netsafe.validate_url(url)


class RobotsTests(unittest.TestCase):
    def test_no_quadratic_blowup_on_blank_lines(self):
        text = "\n" * 500_000 + "User-agent: *\nDisallow:\n"
        _, elapsed = timed(collect.parse_robots, text, "https://example.com", ["/"])
        self.assertLess(elapsed, FAST)

    def test_explicit_group_detection(self):
        text = ("# User-agent: ClaudeBot\n"
                "User-agent: GPTBot # training\n"
                "Disallow: /\n\n"
                "user-agent:perplexitybot\n"
                "Allow: /\n")
        robots, _ = collect.parse_robots(text, "https://example.com", ["/"])
        bots = robots["ai_bots"]
        self.assertTrue(bots["GPTBot"]["explicit_group"])
        self.assertTrue(bots["PerplexityBot"]["explicit_group"])
        self.assertFalse(bots["ClaudeBot"]["explicit_group"])
        self.assertFalse(bots["GPTBot"]["homepage_allowed"])


class SitemapXMLTests(unittest.TestCase):
    URLSET = (b'<?xml version="1.0" encoding="UTF-8"?>'
              b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
              b'<url><loc> https://example.com/a </loc><lastmod>2026-01-01</lastmod></url>'
              b'<url><loc>https://example.com/b</loc></url></urlset>')

    def test_parses_urlset(self):
        tag, entries = collect.parse_sitemap_xml(self.URLSET)
        self.assertEqual(tag, "urlset")
        self.assertEqual(entries, [("https://example.com/a", "2026-01-01"), ("https://example.com/b", None)])

    def test_parses_index_and_respects_limit(self):
        xml = (b'<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
               + b"".join(b"<sitemap><loc>https://example.com/s%d.xml</loc></sitemap>" % i for i in range(10))
               + b"</sitemapindex>")
        tag, entries = collect.parse_sitemap_xml(xml, limit=3)
        self.assertEqual(tag, "sitemapindex")
        self.assertEqual(len(entries), 3)

    def test_rejects_entity_expansion(self):
        bomb = (b'<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
                b'<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>'
                b"<urlset><url><loc>&lol2;</loc></url></urlset>")
        with self.assertRaises(collect.XMLRejected):
            collect.parse_sitemap_xml(bomb)

    def test_rejects_doctype_hidden_after_long_comment(self):
        xml = (b"<?xml version=\"1.0\"?><!--" + b"x" * 20_000 + b"-->"
               b'<!DOCTYPE urlset [<!ENTITY ext SYSTEM "file:///etc/passwd">]>'
               b"<urlset><url><loc>&ext;</loc></url></urlset>")
        with self.assertRaises(collect.XMLRejected):
            collect.parse_sitemap_xml(xml)

    def test_malformed_xml_is_a_value_error(self):
        with self.assertRaises(ValueError):
            collect.parse_sitemap_xml(b"<urlset><url><loc>x</url>")


class HTMLParsingTests(unittest.TestCase):
    @staticmethod
    def page(body: bytes) -> dict:
        return {"body": body, "headers": {"content-type": "text/html; charset=utf-8"},
                "final_url": "https://example.com/", "status": 200}

    def test_unterminated_markup_does_not_hang(self):
        (page, _), elapsed = timed(collect.analyze_page, "https://example.com/",
                                   self.page(b"<p>hi</p>" + b"<a" * 200_000), "example.com")
        self.assertLess(elapsed, FAST)
        self.assertIn("unterminated markup", page["parse_error"])

    def test_normal_page_still_parsed(self):
        html = b"<html><head><title>T</title></head><body><h1>Hello</h1><p>Hello world</p></body></html>"
        page, _ = collect.analyze_page("https://example.com/", self.page(html), "example.com")
        self.assertIsNone(page["parse_error"])
        self.assertEqual(page["title"], "T")
        self.assertEqual(page["h1_count"], 1)
        self.assertEqual(page["word_count"], 3)


    def test_svg_title_is_not_the_page_title(self):
        html = (b"<html><head><title>Real Title</title></head><body>"
                b"<svg><title>logo</title><path d='M0'/></svg><svg/>"
                b"<p>Text</p><title>stray</title></body></html>")
        page, _ = collect.analyze_page("https://example.com/", self.page(html), "example.com")
        self.assertEqual(page["title"], "Real Title")


class MalformedURLTests(unittest.TestCase):
    """Real pages contain hrefs such as http://tel:+380...; they must never stop a crawl."""

    BAD_PORT = "http://tel:+380000000000"

    def test_strip_url_keeps_a_link_with_an_invalid_port(self):
        self.assertEqual(netsafe.strip_url(self.BAD_PORT + "#x"), self.BAD_PORT + "/")
        self.assertEqual(netsafe.strip_url("https://Example.com:99999/a"), "https://example.com:99999/a")
        self.assertEqual(netsafe.strip_url("https://user:pw@example.com:abc/a"), "https://example.com:abc/a")

    def test_strip_url_still_normalises_valid_ports(self):
        self.assertEqual(netsafe.strip_url("https://Example.com:443/a#b"), "https://example.com/a")
        self.assertEqual(netsafe.strip_url("https://example.com:8443/a"), "https://example.com:8443/a")

    def test_page_with_malformed_links_is_parsed(self):
        html = (f'<html><body><h1>Shop</h1><a href="{self.BAD_PORT}">Call</a>'
                '<a href="https://example.com:abc/x">Internal</a><a href="http://[bad">Brackets</a>'
                '<a href="/ok">Fine</a></body></html>').encode()
        page, links = collect.analyze_page("https://example.com/", HTMLParsingTests.page(html), "example.com")
        self.assertEqual(page["h1_count"], 1)
        self.assertIn(self.BAD_PORT + "/", page["external_urls"])
        self.assertIn("https://example.com/ok", links)

    def test_same_site_rejects_an_unparsable_url(self):
        self.assertFalse(collect.same_site("http://[bad", "example.com"))

    def test_malformed_urls_are_refused_not_raised(self):
        for url in (self.BAD_PORT, "http://[bad"):
            with self.assertRaises(netsafe.UnsafeURLError):
                netsafe.validate_url(url)

    def test_malformed_redirect_target_is_an_error_result(self):
        fetcher = netsafe.SafeFetcher()
        fetcher._one = lambda *a: {"status": 301, "raw_headers": {"location": ["http://[bad"]}, "body": b""}
        res = fetcher.fetch("https://example.com/")
        self.assertIn("invalid redirect target", res["error"])


class HeadFallbackTests(unittest.TestCase):
    def test_failed_head_is_rechecked(self):
        self.assertTrue(collect.head_unreliable({"status": 404}))
        self.assertTrue(collect.head_unreliable({"status": 405}))
        self.assertTrue(collect.head_unreliable({"error": "network_error: timeout"}))

    def test_good_or_blocked_head_is_final(self):
        self.assertFalse(collect.head_unreliable({"status": 200}))
        self.assertFalse(collect.head_unreliable({"status": 301}))
        self.assertFalse(collect.head_unreliable({"error": "blocked: DNS resolution failed"}))


class MarkdownTests(unittest.TestCase):
    md = staticmethod(render_report.md_text)

    def test_backtick_flood_is_fast(self):
        for text in ("`" * 5000, "`a" * 50_000, ("``" + "x" * 10) * 10_000):
            with self.subTest(size=len(text)):
                _, elapsed = timed(self.md, text)
                self.assertLess(elapsed, FAST)

    def test_raw_html_is_escaped(self):
        out = self.md('<img src=x onerror=alert(1)> and <script>alert(1)</script>')
        self.assertFalse(raw_html_outside_code(out))
        self.assertNotIn("<", out)

    def test_links_and_images_are_neutralised(self):
        for text in ("![t](https://tracker.example/p.png)", "[click](javascript:alert(1))",
                     "[ref]: https://evil.example/"):
            with self.subTest(text=text):
                out = self.md(text)
                self.assertIsNone(re.search(r"(?<!\\)[\[\]]", out), out)

    def test_code_spans_are_kept(self):
        out = self.md('Add `<link rel="canonical" href="https://example.com/">` to the head')
        self.assertIn('`<link rel="canonical" href="https://example.com/">`', out)
        self.assertFalse(raw_html_outside_code(out))

    def test_joined_values_cannot_pair_backticks_across_each_other(self):
        line = f"### {self.md('`a')} [P1] {self.md('`<img src=x onerror=alert(1)>`')}"
        self.assertFalse(raw_html_outside_code(line))

    def test_backslash_cannot_unbalance_a_code_span(self):
        line = self.md("x\\") + self.md("`<img src=x onerror=alert(1)>`")
        self.assertFalse(raw_html_outside_code(line))

    def test_line_breaks_are_flattened(self):
        out = self.md("`\n<script>alert(1)</script>\n`\r\n<b>x</b>")
        self.assertNotIn("\n", out)
        self.assertNotIn("\r", out)

    def test_code_fence_cannot_be_closed_by_content(self):
        code = "```\n<script>alert(1)</script>\n````"
        fenced = render_report.fence(code)
        opening = fenced.split("\n", 1)[0]
        self.assertGreater(len(opening), 4)
        self.assertTrue(fenced.endswith("\n" + opening))


class PSITests(unittest.TestCase):
    def test_key_is_sent_in_header_not_url(self):
        req = psi.build_request("https://example.com/", "mobile", "test-key-123")
        self.assertNotIn("test-key-123", req.full_url)
        self.assertEqual(req.get_header("X-goog-api-key"), "test-key-123")
        self.assertTrue(req.full_url.startswith("https://www.googleapis.com/"))

    def test_no_key_no_header(self):
        req = psi.build_request("https://example.com/", "mobile", None)
        self.assertIsNone(req.get_header("X-goog-api-key"))

    def test_redirects_are_not_followed(self):
        handler = psi._NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/"))

    def test_redact(self):
        self.assertEqual(psi.redact("err key=abc", "abc"), "err key=[REDACTED]")


class CSVTests(unittest.TestCase):
    def test_formula_cells_are_neutralised(self):
        for bad in ("=HYPERLINK(\"http://evil.example\",\"x\")", "+1+cmd|' /C calc'!A0", "-2+3", "@SUM(A1)",
                    "\t=1", " =1", "＝1"):
            with self.subTest(bad=bad):
                self.assertTrue(render_report.csv_cell(bad).startswith("'"))
        self.assertEqual(render_report.csv_cell("Add JSON-LD"), "Add JSON-LD")

    def test_tasks_csv(self):
        d = {"tasks": [{"id": "T2", "wave": "30d", "priority": "P2", "title": "=cmd()", "steps": ["a", "b"]},
                       {"id": "T1", "wave": "now", "priority": "P1", "title": "Fix", "acceptance": ["ok"]}]}
        import csv
        import io
        rows = list(csv.reader(io.StringIO(render_report.render_csv(d, render_report.DEFAULT_LABELS))))
        L = render_report.DEFAULT_LABELS
        col = rows[0].index
        self.assertEqual([r[0] for r in rows[1:]], ["T1", "T2"])  # sorted by wave
        self.assertEqual(rows[2][col(L["task_title"])], "'=cmd()")
        self.assertEqual(rows[2][col(L["steps"])], "1. a\n2. b")
        self.assertEqual(rows[1][col(L["status"])], L["status_open"])

    def test_tasks_csv_has_evidence_impact_and_status(self):
        import csv
        import io
        d = {"tasks": [{"id": "T1", "wave": "now", "priority": "P1", "title": "Fix",
                        "evidence": ["=HYPERLINK(1)", "Open /contacts"], "impact": "Leads are lost",
                        "status": "partial", "status_note": "12 of 19 done"}]}
        L = render_report.DEFAULT_LABELS
        rows = list(csv.reader(io.StringIO(render_report.render_csv(d, L))))
        col = rows[0].index
        self.assertEqual(rows[1][col(L["evidence_repro"])], "'=HYPERLINK(1)\nOpen /contacts")
        self.assertEqual(rows[1][col(L["impact"])], "Leads are lost")
        self.assertEqual((rows[1][col(L["status"])], rows[1][col(L["status_note"])]),
                         (L["status_partial"], "12 of 19 done"))

    def test_status_comes_from_changes_when_id_and_title_match(self):
        ch = {"tasks": [{"id": "T1", "title": "Add canonical tags", "status": "fixed", "note": "ok"}]}
        same = {"id": "T1", "title": "Add canonical tags to all pages"}
        other = {"id": "T1", "title": "Compress hero images"}
        self.assertEqual(render_report.task_status(same, ch), ("fixed", "ok"))
        self.assertEqual(render_report.task_status(other, ch), (None, ""))
        self.assertEqual(render_report.task_status({"status": "bogus"}, None), (None, ""))


class ScoringTests(unittest.TestCase):
    REPORT = {
        "scores": [{"key": "technical", "area": "Technical SEO", "score": 50},
                   {"key": "onpage", "area": "On-page"},
                   {"key": "visibility", "area": "AI visibility"}],
        "weaknesses": [{"title": "a", "severity": "critical", "area": "Technical SEO"},
                       {"title": "b", "severity": "low", "area_key": "technical"},
                       {"title": "c", "severity": "bogus", "area": "On-page"},
                       {"title": "d", "severity": "high", "area_key": "visibility"}],
        "geo_visibility": {"checks": [
            {"query_type": "brand", "mentioned": True},
            {"query_type": "non_brand", "mentioned": False},
            {"query_type": "non_brand", "mentioned": True},
            {"query_type": "non-brand", "mentioned": "no", "cited_url": "https://example.com/"},
            {"query_type": "non_brand", "mentioned": "n/a"}]},
    }

    def test_area_scores_come_from_deductions(self):
        scores, readiness, warnings = render_report.compute_scores(self.REPORT)
        by_key = {x["key"]: x["score"] for x in scores}
        self.assertEqual(by_key["technical"], 73)   # 100 - 25 - 2
        self.assertEqual(by_key["onpage"], 94)      # unknown severity counts as medium
        self.assertEqual(readiness, 81)             # (73*1.5 + 94) / 2.5 = 81.4
        self.assertTrue(any("stated score 50" in w for w in warnings))

    def test_visibility_uses_only_non_brand_checks(self):
        vis = render_report.compute_visibility(self.REPORT)
        self.assertEqual((vis["hits"], vis["total"]), (2, 3))
        self.assertEqual(vis["score"], 53)          # (0 + 0.6 + 1) / 3

    def test_too_few_checks_is_not_measured(self):
        vis = render_report.compute_visibility({"geo_visibility": {"checks": [
            {"query_type": "non_brand", "mentioned": False}]}})
        self.assertIsNone(vis["score"])

    def test_html_escapes_deduction_titles(self):
        d = dict(self.REPORT, weaknesses=[{"title": "<script>x</script>", "severity": "high",
                                           "area_key": "technical"}])
        body, _ = render_report.render_html(d, render_report.DEFAULT_LABELS)
        self.assertNotIn("<script>", body)


class SanityFlagTests(unittest.TestCase):
    @staticmethod
    def pages(n, **kw):
        base = {"title": "Home", "status": 200, "word_count": 500, "parse_error": None}
        return [dict(base, url=f"https://example.com/{i}", **kw) for i in range(n)]

    def codes(self, *args):
        return {f["code"] for f in collect.sanity_flags(*args)}

    def test_healthy_crawl_has_no_flags(self):
        pages = [dict(p, title=f"Page {i}") for i, p in enumerate(self.pages(10))]
        links = [{"status": 200}] * 10
        self.assertEqual(self.codes(pages, links, [], 50, 25), set())

    def test_collection_problems_are_flagged(self):
        pages = self.pages(6, title="Just a moment...", word_count=10, status=403)
        links = [{"status": 404}] * 6
        failed = [{"url": "x", "error": "network_error"}] * 4
        self.assertEqual(self.codes(pages, links, failed, 100, 25),
                         {"bot_protection_suspected", "identical_titles", "mostly_empty_pages",
                          "most_links_broken", "many_fetch_failures"})

    def test_few_pages_reached(self):
        self.assertIn("few_pages_reached", self.codes(self.pages(2), [], [], 300, 25))


class EntityTests(unittest.TestCase):
    HTML = (b"<html><head><title>Clinic</title>"
            b"<meta property='og:site_name' content='Clinic LA'>"
            b"<script type='application/ld+json'>{\"@type\":\"Dentist\",\"name\":\"Clinic LA\","
            b"\"telephone\":\"+1 310-208-8273\",\"address\":{\"streetAddress\":\"1 Main St\","
            b"\"addressLocality\":\"Los Angeles\"},\"sameAs\":[\"https://www.instagram.com/clinic\"]}</script>"
            b"</head><body><div itemscope itemtype='https://schema.org/LocalBusiness'>"
            b"<span itemprop='streetAddress'>1 Main St<br>Ste 3</span>"
            b"<span itemprop='addressLocality'>Los Angeles</span>"
            b"<a href='tel:(310) 208-8273'>call</a></div>"
            b"<a href='https://www.facebook.com/clinic'>fb</a><a href='https://www.google.com/search?q=x'>g</a>"
            b"<a href='https://maps.app.goo.gl/abc'>map</a></body></html>")

    def test_nap_is_extracted_and_merged(self):
        page, _ = collect.analyze_page("https://example.com/", HTMLParsingTests.page(self.HTML), "example.com")
        ent = page["entity"]
        self.assertIn({"prop": "streetAddress", "value": "1 Main St Ste 3"}, ent["microdata_nap"])
        self.assertEqual(ent["profile_links"], ["https://maps.app.goo.gl/abc", "https://www.facebook.com/clinic"])
        summary = collect.summarize_entity([page])
        self.assertEqual(summary["names"][0]["value"], "Clinic LA")
        self.assertEqual(len(summary["phones"]), 1)          # same number in two formats
        self.assertEqual(summary["phones"][0]["pages"], 2)
        sources = {a["source"] for a in summary["addresses"]}
        self.assertEqual(sources, {"json-ld", "microdata"})

    def test_procedure_names_are_not_business_names(self):
        page = {"title": "x", "structured_data": {"json_ld": {"nodes": [
            {"type": ["MedicalProcedure"], "name": "Clear Braces"},
            {"type": ["Orthodontist"], "name": "Clinic LA"}], "same_as": []}}}
        names = [n["value"] for n in collect.summarize_entity([page])["names"]]
        self.assertEqual(names, ["Clinic LA"])

    def test_unclosed_itemprop_is_bounded(self):
        html = b"<html><body><span itemprop='telephone'>" + b"<b>x</b>" * 5000
        (page, _), elapsed = timed(collect.analyze_page, "https://example.com/",
                                   HTMLParsingTests.page(html), "example.com")
        self.assertLess(elapsed, FAST)


class BenchmarkTests(unittest.TestCase):
    @staticmethod
    def crawl(n_pages, **page_kw):
        base = {"title": "T", "word_count": 100, "question_headings": 0, "headings": [], "canonical": [],
                "ttfb_ms": 100, "html_bytes": 2048, "url": "https://a.example/",
                "structured_data": {"json_ld": {"types": [], "nodes": []}, "microdata_types": []}}
        pages = [dict(base, url=f"https://a.example/{i}", **page_kw) for i in range(n_pages)]
        return {"pages": pages, "final_origin": "https://www.a.example",
                "llms_txt": {"/llms.txt": {"status": 200, "looks_like_html": True}}}

    def test_soft_404_llms_txt_is_absent(self):
        self.assertFalse(benchmark.metrics(self.crawl(2), 2)["llms_txt"])

    def test_totals_use_the_sample_presence_uses_all(self):
        crawl = self.crawl(10, question_headings=1)
        crawl["pages"][9]["headings"] = [{"level": 1, "text": "Braces prices"}]
        m = benchmark.metrics(crawl, 3)
        self.assertEqual(m["question_headings"], 3)
        self.assertEqual(m["pages_analyzed"], 10)
        self.assertEqual(m["price_pages"], ["https://a.example/9"])

    def test_cost_question_is_not_a_price_page(self):
        crawl = self.crawl(1)
        crawl["pages"][0]["headings"] = [{"level": 2, "text": "How much does it cost?"}]
        self.assertEqual(benchmark.metrics(crawl, 1)["price_pages"], [])


class EntityRenderTests(unittest.TestCase):
    def test_entity_and_benchmark_are_escaped(self):
        evil = "<img src=x onerror=alert(1)>"
        d = {"entity": {"site_nap": {"name": evil}, "listings": [{"source": evil, "url": "javascript:alert(1)",
                                                                  "address": "mismatch", "note": evil}],
                        "claims_gap": [{"claim": evil, "found_on": evil, "on_site": False}]},
             "benchmark": {"pages_per_site": 3, "sites": [
                 {"role": "client", "host": evil, "url": "https://a.example/",
                  "metrics": {"schema_types": [evil], "price_pages": ["javascript:alert(1)"]}},
                 {"role": "competitor", "host": "b.example", "url": "https://b.example/", "metrics": {}}]},
             "benchmark_extra": {"b.example": {"maps_reviews": evil}}}
        body, _ = render_report.render_html(d, render_report.DEFAULT_LABELS)
        self.assertNotIn("<img", body)
        self.assertNotIn('href="javascript', body)


class CompareTests(unittest.TestCase):
    PREV = {"site": {"audit_date": "2026-01-01"},
            "scores": [{"key": "technical", "area": "Technical SEO"}],
            "weaknesses": [{"key": "no-canonical", "title": "No canonical tags", "severity": "medium",
                            "area_key": "technical"},
                           {"title": "Sitemap missing from robots.txt", "severity": "low", "area_key": "technical"},
                           {"title": "Old address on listings", "severity": "high", "area_key": "local"}],
            "geo_visibility": {"checks": [{"engine": "Perplexity", "query": "best x", "mentioned": False}]}}
    CUR = {"site": {"audit_date": "2026-02-01"},
           "scores": [{"key": "technical", "area": "Технічне SEO"}],
           "weaknesses": [{"key": "no-canonical", "title": "Canonical відсутній", "severity": "low",
                           "area_key": "technical"},
                          {"title": "Sitemap missing in robots.txt file", "severity": "low", "area_key": "technical"},
                          {"title": "No HSTS header", "severity": "medium", "area_key": "trust"}],
           "geo_visibility": {"checks": [{"engine": "perplexity", "query": "Best X ", "mentioned": True,
                                          "cited_url": "https://example.com/"}]}}

    def test_issues_are_tracked_by_key_then_title(self):
        w = compare.weakness_changes(self.PREV, self.CUR)
        self.assertEqual([x["title"] for x in w["fixed"]], ["Old address on listings"])
        self.assertEqual([x["title"] for x in w["new"]], ["No HSTS header"])
        self.assertEqual(len(w["still_open"]), 2)
        self.assertEqual(w["still_open"][0]["severity_before"], "medium")

    def test_areas_match_by_key_across_languages(self):
        areas = compare.area_changes(self.PREV, self.CUR)
        self.assertEqual(areas, [{"key": "technical", "area": "Технічне SEO", "before": 92, "after": 96}])

    def test_checks_match_case_insensitively(self):
        checks = compare.check_changes(self.PREV, self.CUR)
        self.assertEqual((checks[0]["before"], checks[0]["after"]), ("no", "cited"))

    def test_changes_section_is_escaped(self):
        evil = "<script>alert(1)</script>"
        ch = {"previous": {"audit_date": evil, "readiness": 50}, "current": {"readiness": 60},
              "areas": [{"area": evil, "before": 1, "after": 2}],
              "weaknesses": {"fixed": [{"title": evil}], "new": [], "still_open": []},
              "checks": [{"engine": evil, "query": evil, "before": evil, "after": "cited"}],
              "site_metrics": [{"metric": evil, "before": evil, "after": 1}]}
        html_out = render_report.render_changes(ch, render_report.DEFAULT_LABELS)
        self.assertNotIn("<script", html_out)


class GapsTests(unittest.TestCase):
    def write(self, name, text):
        import tempfile
        d = tempfile.mkdtemp()
        path = os.path.join(d, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_keyword_files(self):
        rows = gaps.read_keywords(self.write("k.csv", "Ключова фраза;Популярність;Кластер\n"
                                                      "брекети ціна київ;70;Ціни\nбрекети ціна київ;70;Ціни\n"
                                                      "елайнери;inf;\n"))
        self.assertEqual(rows, [{"query": "брекети ціна київ", "popularity": 70, "cluster": "Ціни"},
                                {"query": "елайнери"}])
        self.assertEqual(gaps.read_keywords(self.write("k.txt", "a b\n\nc d\n")), [{"query": "a b"}, {"query": "c d"}])
        with self.assertRaises(ValueError):
            gaps.read_keywords(self.write("k.csv", "foo,bar\nx,y\n"))

    def test_huge_csv_cell_does_not_crash(self):
        big = gaps.read_keywords(self.write("big.csv", "query\n" + "a" * 300_000 + "\n"))
        self.assertEqual(len(big[0]["query"]), 200)                 # clipped, no csv.Error
        with self.assertRaises(ValueError):                          # over the field limit: a clear error
            gaps.read_keywords(self.write("huge.csv", "query\n" + "a" * 1_500_000 + "\n"))

    def test_matching_uses_pages_and_uncrawled_urls(self):
        crawl = {"pages": [{"title": "Braces for adults", "url": "https://a.example/adults",
                            "headings": [{"level": 1, "text": "Adult braces"}], "text_excerpt": "Invisalign too"}],
                 "uncrawled_urls": ["https://a.example/orthodontist-beverly-hills"]}
        pages = gaps.page_index(crawl)
        self.assertEqual(gaps.match(gaps.stems("braces for adults"), pages)["status"], "covered")
        bh = gaps.match(gaps.stems("orthodontist beverly hills"), pages)
        self.assertEqual((bh["status"], bh.get("url_only")), ("covered", True))
        self.assertEqual(gaps.match(gaps.stems("invisalign cost"), pages)["status"], "weak")
        self.assertEqual(gaps.match(gaps.stems("jaw surgery"), pages)["status"], "missing")

    def test_competitor_topics_skip_one_site_boilerplate(self):
        def site(host, heads):
            return {"final_origin": f"https://{host}", "pages": [
                {"title": "x", "url": f"https://{host}/{i}", "headings": [{"level": 2, "text": h}]}
                for i, h in enumerate(heads)]}
        client = site("c.example", ["Lingual braces guide", "Orthodontic treatment for kids"])
        comp = site("b.example", ["Quick links menu", "Quick links menu", "Lingual braces candidates",
                                  "Classic vintage car show"])
        vocab = gaps.niche_vocab([client, comp])
        topics = [t["topic"] for t in gaps.competitor_topics([comp], set(), vocab, set())]
        self.assertEqual(topics, ["Lingual braces candidates"])

    def test_gaps_section_is_escaped(self):
        evil = "<img src=x onerror=alert(1)>"
        g = {"queries_total": 1, "counts": {"missing": 1},
             "clusters": [{"cluster": evil, "queries": 1, "missing": 1}],
             "missing": [{"query": evil, "cluster": evil, "popularity": evil, "page": "javascript:alert(1)"}],
             "competitor_topics_missing": [{"topic": evil, "source": evil, "url": "javascript:x"}]}
        html_out = render_report.render_gaps(g, evil, render_report.DEFAULT_LABELS)
        self.assertNotIn("<img", html_out)
        self.assertNotIn('href="javascript', html_out)


class GSCTests(unittest.TestCase):
    """Search Console exports: parsing, opportunities, period comparison (offline)."""

    def zip(self, files):
        import tempfile
        import zipfile
        path = os.path.join(tempfile.mkdtemp(), "export.zip")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            for name, text in files.items():
                z.writestr(name, text)
        return path

    @staticmethod
    def dates(start_day, n, clicks, impressions, month="2026-10"):
        return "Date,Clicks,Impressions,CTR,Position\n" + "".join(
            f"{month}-{start_day + i:02d},{clicks},{impressions},1%,10\n" for i in range(n))

    def test_tables_are_recognised_by_content_in_three_languages(self):
        for head in ("Top queries,Clicks,Impressions,CTR,Position", "Популярні запити,Кліки,Покази,CTR,Позиція",
                     "Популярные запросы,Клики,Показы,CTR,Позиция"):
            d = gsc.load_export([self.zip({"a.csv": head + "\nsize chart,\"1,234\",20000,6.17%,\"3,4\"\n",
                                           "b.csv": "X,A,B,C,D\nhttps://a.example/en,5,50,10%,7.5\n"})])
            self.assertEqual(d["queries"][0], {"key": "size chart", "clicks": 1234, "impressions": 20000, "position": 3.4})
            self.assertEqual(d["pages"][0]["clicks"], 5)

    def test_countries_and_unknown_tables_are_not_taken_for_queries(self):
        d = gsc.load_export([self.zip({"q.csv": "Top queries,Clicks,Impressions,CTR,Position\na b,1,2,50%,1\n",
                                       "c.csv": "Country,Clicks,Impressions,CTR,Position\nUkraine,9,9,100%,1\n",
                                       "z.csv": "foo,bar\n1,2\n"})])
        self.assertEqual([r["key"] for r in d["queries"]], ["a b"])
        self.assertEqual(sorted(d["skipped"]), ["c.csv", "z.csv"])

    def test_comparison_export_is_refused_with_a_clear_message(self):
        z = self.zip({"q.csv": "Top queries,Now Clicks,Before Clicks,Now Impressions,Before Impressions,Now CTR,"
                               "Before CTR,Now Position,Before Position\na,1,2,3,4,1%,1%,1,2\n"})
        with self.assertRaisesRegex(ValueError, "each period separately"):
            gsc.load_export([z])

    def test_oversized_archive_member_is_refused(self):
        old, gsc.MAX_FILE_BYTES = gsc.MAX_FILE_BYTES, 1000
        try:
            with self.assertRaisesRegex(ValueError, "too large"):
                gsc.load_export([self.zip({"q.csv": "query,clicks\n" + "a" * 100_000})])
        finally:
            gsc.MAX_FILE_BYTES = old

    def test_bad_archive_and_empty_input(self):
        import tempfile
        bad = os.path.join(tempfile.mkdtemp(), "x.zip")
        with open(bad, "wb") as fh:
            fh.write(b"not a zip")
        with self.assertRaises(ValueError):
            gsc.load_export([bad])
        with self.assertRaises(ValueError):
            gsc.load_export([self.zip({"z.csv": "foo,bar\n1,2\n"})])

    def test_opportunities_skip_brand_and_small_queries(self):
        def q(key, clicks, impressions, position):
            return {"key": key, "clicks": clicks, "impressions": impressions, "position": position}
        rows = [q(f"good {i}", 50, 1000, 5.0) for i in range(5)]
        rows += [q("blue harbor login", 0, 900, 2.0), q("weak snippet", 2, 1000, 6.0), q("almost there", 1, 400, 13.0),
                 q("far away", 0, 300, 45.0), q("tiny", 0, 3, 5.0), q("few data", 0, 25, 9.0)]
        o = gsc.opportunities(rows, ["BlueHarbor"], 20)
        self.assertEqual([x["query"] for x in o["low_ctr"]], ["weak snippet", "few data"])
        self.assertEqual(o["low_ctr"][0]["site_ctr"], 4.97)     # the site's own CTR in this position band, without this query
        self.assertNotIn("thin_data", o["low_ctr"][0])
        self.assertTrue(o["low_ctr"][1]["thin_data"])
        self.assertEqual([x["query"] for x in o["near_top10"]], ["almost there"])
        self.assertEqual([x["query"] for x in o["far"]], ["far away"])

    def test_url_variants_ignore_anchors(self):
        rows = [{"key": k, "clicks": 1, "impressions": 10, "position": 5.0} for k in (
            "https://a.example/en", "https://www.a.example/en/", "https://a.example/en?x=1",
            "https://a.example/ru", "https://a.example/ru#faq")]
        v = gsc.url_variants(rows)
        self.assertEqual(len(v), 1)
        self.assertEqual(len(v[0]["urls"]), 3)

    def test_language_and_section_groups(self):
        rows = [{"key": k, "clicks": 1, "impressions": 10, "position": 5.0} for k in (
            "https://a.example/", "https://a.example/en/guides/x", "https://a.example/uk/guides/y", "https://a.example/uk")]
        g = gsc.groups(rows)
        self.assertEqual({x["group"]: x["pages"] for x in g["languages"]}, {"uk": 2, "en": 1, "/": 1})
        self.assertEqual({x["group"]: x["pages"] for x in g["sections"]}, {"/guides": 2, "/": 2})

    def test_compare_periods(self):
        head = "Top queries,Clicks,Impressions,CTR,Position\n"
        prev = gsc.load_export([self.zip({"d.csv": self.dates(1, 10, 10, 100),
                                          "q.csv": head + "a,10,100,1%,12\nold,5,50,1%,4\n"})])
        cur = gsc.load_export([self.zip({"d.csv": self.dates(11, 10, 20, 150),
                                         "q.csv": head + "a,30,200,1%,8\nnew,3,40,1%,9\n"})])
        c = gsc.compare_periods(cur, prev, ["a", "missing one"])
        self.assertEqual((c["totals"]["previous"]["clicks"], c["totals"]["current"]["clicks"]), (100, 200))
        self.assertTrue(c["comparable"])
        a = next(x for x in c["queries"]["improved"] if x["key"] == "a")
        self.assertEqual((a["clicks_before"], a["clicks_now"], a["position_before"], a["position_now"]), (10, 30, 12, 8))
        self.assertEqual([x["key"] for x in c["queries"]["only_now"]], ["new"])
        self.assertEqual([x["key"] for x in c["queries"]["only_before"]], ["old"])
        self.assertEqual([t["clicks_now"] for t in c["targets"]], [30, None])

    def test_incomparable_periods_are_flagged(self):
        def codes(cur, prev):
            return gsc.compare_periods(cur, prev, [])["warnings"]
        a = gsc.load_export([self.zip({"d.csv": self.dates(1, 10, 10, 100), "f.csv": "Filter,Value\nCountry,Ukraine\n"})])
        b = gsc.load_export([self.zip({"d.csv": self.dates(5, 20, 20, 150)})])
        self.assertEqual(set(codes(b, a)), {"different_length", "periods_overlap", "filters_differ"})
        self.assertIn("periods_swapped", codes(a, b))
        q = gsc.load_export([self.zip({"q.csv": "query,clicks,impressions,ctr,position\na,1,2,1%,3\n"})])
        self.assertIn("dates_unknown", codes(q, q))

    def test_indexing_export(self):
        d = gsc.load_export([self.zip({"c.csv": "Date,Not indexed,Indexed,Impressions\n2026-10-01,50,10,1\n2026-10-02,40,20,1\n",
                                       "r.csv": "Reason,Source,Validation,Pages\nCrawled - currently not indexed,Google,x,33\n"})])
        self.assertEqual((d["indexing"]["indexed"], d["indexing"]["not_indexed"], d["indexing"]["date"]), (20, 40, "2026-10-02"))
        self.assertEqual(d["indexing"]["reasons"], [{"reason": "Crawled - currently not indexed", "pages": 33}])

    def test_query_page_table_finds_competing_pages(self):
        d = gsc.load_export([self.zip({"s.csv": "Query,Page,Clicks,Impressions,CTR,Position\n"
                                                "a,https://a.example/1,1,60,1%,8\na,https://a.example/2,1,40,1%,9\n"
                                                "b,https://a.example/1,1,99,1%,8\nb,https://a.example/2,0,1,1%,9\n"})])
        self.assertEqual([x["query"] for x in gsc.competing_pages(d["query_pages"], 20)], ["a"])
        self.assertEqual(sorted(r["key"] for r in d["queries"]), ["a", "b"])

    def test_section_is_escaped(self):
        evil = "<img src=x onerror=alert(1)>"
        row = {"query": evil, "key": evil, "clicks": evil, "impressions": evil, "position": evil, "page": "javascript:alert(1)"}
        g = {"baseline": {"totals": {"clicks": 1}, "period": {"start": evil, "end": evil}},
             "opportunities": {"low_ctr": [row], "near_top10": [row], "far": [row]}, "top_pages": [row],
             "languages": [{"group": evil}], "sections": [{"group": evil}], "url_variants": [{"urls": [evil, "javascript:x"]}],
             "competing_pages": [{"query": evil, "pages": [row]}], "no_impressions": ["javascript:x", evil],
             "indexing": {"indexed": evil, "not_indexed": 1, "reasons": [{"reason": evil, "pages": evil}]},
             "comparison": {"warnings": [evil, "periods_overlap"], "totals": {"current": {"clicks": 2}, "previous": {"clicks": 1}},
                            "queries": {"improved": [row]}, "targets": [row]}}
        out = render_report.render_gsc(g, evil, render_report.DEFAULT_LABELS)
        self.assertNotIn("<img", out)
        self.assertNotIn('href="javascript', out)
        self.assertEqual(render_report.render_gsc({}, None, render_report.DEFAULT_LABELS), "")


class TaskStatusTests(unittest.TestCase):
    PREV = {"weaknesses": [{"key": "no-canonical", "title": "No canonical", "severity": "high"},
                           {"key": "dup-desc", "title": "Duplicate descriptions", "severity": "medium"},
                           {"key": "no-hsts", "title": "No HSTS", "severity": "medium"}],
            "tasks": [{"id": "T1", "title": "Add canonicals", "fixes": ["no-canonical"]},
                      {"id": "T2", "title": "Rewrite descriptions", "fixes": ["dup-desc"]},
                      {"id": "T3", "title": "Security headers", "fixes": ["no-hsts", "no-canonical"]},
                      {"id": "T4", "title": "Enable HSTS header", "fixes": ["no-hsts"]},
                      {"id": "T5", "title": "No HSTS", },
                      {"id": "T6", "title": "Something unrelated entirely"},
                      {"id": "T7", "title": "Rewrite descriptions by hand", "fixes": ["dup-desc"]}]}
    CUR = {"weaknesses": [{"key": "dup-desc", "title": "Duplicate descriptions", "severity": "low"},
                          {"key": "no-hsts", "title": "No HSTS", "severity": "medium"}],
           "task_status_overrides": {"T7": {"status": "partial", "note": "12 of 19 rewritten"},
                                     "T6": {"status": "nonsense"}}}

    def test_statuses(self):
        by_id = {x["id"]: x for x in compare.task_changes(self.PREV, self.CUR)}
        self.assertEqual(by_id["T1"]["status"], "fixed")        # canonical gone
        self.assertEqual(by_id["T2"]["status"], "partial")      # still open, severity lowered
        self.assertEqual(by_id["T3"]["status"], "partial")      # one of two keys gone
        self.assertEqual(by_id["T4"]["status"], "unchanged")
        self.assertEqual((by_id["T5"]["status"], by_id["T5"]["basis"]), ("unchanged", "title"))
        self.assertEqual(by_id["T6"]["status"], "unknown")      # invalid override is ignored
        self.assertEqual((by_id["T7"]["status"], by_id["T7"]["note"], by_id["T7"]["basis"]),
                         ("partial", "12 of 19 rewritten", "override"))

    def test_status_table_is_escaped(self):
        evil = "<script>alert(1)</script>"
        ch = {"tasks": [{"id": evil, "title": evil, "status": "fixed", "note": evil},
                        {"id": "T2", "title": "x", "status": evil}]}
        html_out = render_report.render_changes(ch, render_report.DEFAULT_LABELS)
        self.assertNotIn("<script", html_out)
        self.assertIn(render_report.DEFAULT_LABELS["status_unknown"], html_out)


class AnalyticsTests(unittest.TestCase):
    def tools(self, srcs=(), inline=(), iframes=()):
        return {t["tool"]: t["ids"] for t in extras.detect_analytics(list(srcs), list(inline), list(iframes))["tools"]}

    def test_standard_snippets(self):
        found = self.tools(
            srcs=["https://www.googletagmanager.com/gtag/js?id=G-ABCDEF1234",
                  "https://connect.facebook.net/en_US/fbevents.js", "https://www.clarity.ms/tag/abcdefghij"],
            inline=["window.dataLayer=window.dataLayer||[];gtag('config','G-ABCDEF1234');fbq('init','1234567890');"
                    "(function(w,d,s,l,i){})(window,document,'script','dataLayer','GTM-ABC1234');"],
            iframes=["https://www.googletagmanager.com/ns.html?id=GTM-ABC1234"])
        self.assertEqual(found["Google Analytics (gtag.js)"], ["G-ABCDEF1234"])
        self.assertEqual(found["Google Tag Manager"], ["GTM-ABC1234"])
        self.assertEqual(found["Meta Pixel"], ["1234567890"])
        self.assertIn("Microsoft Clarity", found)

    def test_disabled_config_is_not_a_tracker(self):
        cfg = ("metaPixel: { enabled: false, pixelIds: [], scriptUrl: 'https://connect.facebook.net/en_US/fbevents.js' },"
               " clarity: { id: 'x' }, ym: 'mc.yandex.ru/metrika/tag.js'")
        self.assertEqual(self.tools(inline=[cfg]), {})

    def test_obsolete_and_double_counting_flags(self):
        def page(url, tools):
            return {"url": url, "analytics": {"tools": tools, "event_snippets": {}}}
        ga = {"tool": "Google Analytics (gtag.js)", "ids": ["G-AAAAAAAA", "UA-1234567-1"]}
        gtm = {"tool": "Google Tag Manager", "ids": ["GTM-ABC1234"]}
        pages = [page("a", [ga, gtm]), page("b", [gtm]), page("c", [gtm])]
        codes = {f["code"] for f in extras.summarize_analytics(pages)["flags"]}
        self.assertEqual(codes, {"obsolete_universal_analytics", "gtm_and_direct_gtag", "tracking_on_some_pages_only"})
        self.assertEqual({f["code"] for f in extras.summarize_analytics([page("a", [])])["flags"]},
                         {"no_analytics_detected"})

    def test_huge_inline_script_is_fast(self):
        blob = "gtag(" * 20_000 + "fbq(" * 20_000
        _, elapsed = timed(extras.detect_analytics, [], [blob[:6000]] * 40, [])
        self.assertLess(elapsed, FAST)


class FormTests(unittest.TestCase):
    HTML = (b"<html><head><title>t</title></head><body>"
            b"<form action='/send' method='post' id='lead'>"
            b"<input type='text' name='name' required><input type='email' name='email' required>"
            b"<input type='tel' name='phone'><textarea name='msg'></textarea>"
            b"<input type='text' name='website' style='display:none' tabindex='-1'>"
            b"<input type='hidden' name='csrf_token' value='SECRET'>"
            b"<input type='checkbox' name='privacy_consent'>"
            b"<div class='g-recaptcha' data-sitekey='k'></div><button>Send</button></form>"
            b"<form action='http://example.com/s' method='get'><input type='email' name='mail'></form>"
            b"<input type='text' name='outside'></body></html>")

    def test_form_inventory(self):
        page, _ = collect.analyze_page("https://example.com/", HTMLParsingTests.page(self.HTML), "example.com")
        f1, f2 = page["forms"]
        self.assertEqual((f1["field_count"], f1["required_count"]), (5, 2))   # honeypot excluded
        self.assertEqual((f1["captcha"], f1["honeypot_suspected"], f1["csrf_token"]), ("reCAPTCHA", True, True))
        self.assertTrue(f1["has_email"] and f1["has_phone"] and f1["has_textarea"] and f1["has_submit"])
        self.assertTrue(f1["consent_checkbox"])
        self.assertTrue(f2["action_insecure"])
        self.assertEqual(page["orphan_fields"], 1)
        self.assertNotIn("SECRET", repr(page["forms"]))                      # values are never stored

    def test_summary_flags_unprotected_forms(self):
        page, _ = collect.analyze_page("https://example.com/", HTMLParsingTests.page(self.HTML), "example.com")
        summary = extras.summarize_forms([page, page])
        self.assertEqual(summary["unique_forms"], 2)
        self.assertEqual(summary["forms_without_visible_spam_protection"], 1)
        self.assertEqual((summary["forms_with_get_method"], summary["forms_posting_insecurely"]), (1, 1))
        self.assertEqual(summary["forms"][0]["pages"], 2)

    def test_contact_links(self):
        html = (b"<html><body><a href='tel:+1555'>c</a><a href='mailto:a@b.c'>m</a>"
                b"<a href='https://wa.me/1555'>w</a><a href='viber://chat?number=1'>v</a>"
                b"<a href='https://t.me/x'>t</a></body></html>")
        page, _ = collect.analyze_page("https://example.com/", HTMLParsingTests.page(html), "example.com")
        self.assertEqual(page["contact_links"], {"tel": 1, "mailto": 1, "whatsapp": 1, "viber": 1, "telegram": 1})


class HreflangTests(unittest.TestCase):
    key = staticmethod(lambda u: (u or "").rstrip("/").lower())
    same = staticmethod(lambda u: "example.com" in u)

    def page(self, url, alts, lang="en", **kw):
        return {"url": url, "final_url": url, "title": "t", "status": 200, "lang": lang,
                "hreflang": [{"hreflang": c, "href": h} for c, h in alts], **kw}

    def check(self, pages, extra=None):
        return extras.hreflang_check(pages, extra or {}, self.key, self.same)

    def test_valid_cluster_has_no_issues(self):
        en, uk = "https://example.com/", "https://example.com/uk/"
        alts = [("en", en), ("uk", uk), ("x-default", en)]
        res = self.check([self.page(en, alts), self.page(uk, alts, lang="uk")])
        self.assertEqual(res["issue_counts"], {})
        self.assertTrue(res["x_default_present"])

    def test_problems(self):
        en, uk = "https://example.com/", "https://example.com/uk/"
        pages = [self.page(en, [("en", en), ("uk", uk), ("english", en), ("de", "https://example.com/de/")]),
                 self.page(uk, [("uk", uk)], lang="ru"),
                 self.page("https://example.com/fr/", [("fr-FR", "https://example.com/fr/x")], lang="fr")]
        extra = {self.key("https://example.com/de/"): {"url": "https://example.com/de/", "status": 404}}
        counts = self.check(pages, extra)["issue_counts"]
        self.assertEqual(counts.get("invalid_code"), 1)
        self.assertEqual(counts.get("no_return_link"), 1)            # uk does not link back to en
        self.assertEqual(counts.get("alternate_error"), 1)           # de returns 404
        self.assertEqual(counts.get("lang_mismatch"), 1)             # html lang=ru, hreflang uk
        self.assertEqual(counts.get("missing_self_reference"), 1)    # /fr/ lists only /fr/x

    def test_missing_alternates_are_listed_for_fetching(self):
        en = "https://example.com/"
        pages = [self.page(en, [("en", en), ("uk", "https://example.com/uk/"), ("de", "https://other.org/de/")])]
        self.assertEqual(extras.hreflang_missing(pages, self.key, self.same, 5), ["https://example.com/uk/"])


class AssetTests(unittest.TestCase):
    def test_records_and_summary(self):
        def rec(kind, url, size, ctype, enc=None, cache="max-age=60"):
            res = {"status": 200, "headers": {"content-length": str(size), "content-type": ctype,
                                              **({"content-encoding": enc} if enc else {}),
                                              **({"cache-control": cache} if cache else {})}}
            return extras.asset_record(kind, url, res)
        items = [rec("image", "https://x/a.jpg", 900_000, "image/jpeg"),
                 rec("image", "https://x/b.webp", 50_000, "image/webp", cache="max-age=31536000"),
                 rec("script", "https://x/app.js", 400_000, "application/javascript"),
                 rec("stylesheet", "https://x/s.css", 90_000, "text/css", enc="gzip", cache=None)]
        out = extras.summarize_assets(items)
        self.assertEqual(out["images"]["over_200kb"], 1)
        self.assertEqual(out["images"]["over_500kb"], 1)
        self.assertEqual(out["images"]["modern_format_share_pct"], 50)
        self.assertEqual(out["images"]["short_cache"], 1)
        self.assertEqual(out["scripts"]["uncompressed_text"], 1)
        self.assertEqual(out["stylesheets"]["no_cache_header"], 1)
        self.assertEqual(out["images"]["largest"][0]["kb"], 879)

    def test_external_links(self):
        self.assertEqual([extras.classify_external(r) for r in (
            {"status": 200}, {"status": 999}, {"status": 403}, {"status": 404}, {"status": 503},
            {"error": "network_error"})], ["ok", "bot_blocked", "bot_blocked", "broken", "server_error", "unreachable"])
        pages = [{"url": "p1", "external_urls": ["https://a.example/1", "https://a.example/2", "https://a.example/3",
                                                 "https://b.example/1"]},
                 {"url": "p2", "external_urls": ["https://a.example/1", "https://c.example/x"]}]
        picked = extras.pick_external(pages, 5)
        self.assertEqual([u for u, _ in picked], ["https://a.example/1", "https://b.example/1", "https://c.example/x",
                                                  "https://a.example/2"])
        self.assertEqual(picked[0][1], "p1")


class V062Tests(unittest.TestCase):
    def test_large_hreflang_sets_are_kept(self):
        links = "".join(f"<link rel='alternate' hreflang='x{i:03d}' href='https://example.com/l{i}/'>"
                        for i in range(120))
        html = ("<html><head><title>t</title>" + links +
                "<link rel='alternate' hreflang='uk' href='https://example.com/uk/'></head><body></body></html>")
        page, _ = collect.analyze_page("https://example.com/", HTMLParsingTests.page(html.encode()), "example.com")
        self.assertEqual(len(page["hreflang"]), 121)
        self.assertEqual(page["hreflang"][-1]["hreflang"], "uk")   # entries after the 40th survive

    def test_creates_page_adds_checklist_once(self):
        L = render_report.DEFAULT_LABELS
        task = {"id": "T1", "title": "Create a price page", "wave": "30d", "creates_page": True,
                "acceptance": ["Prices in dollars"]}
        self.assertEqual(render_report.task_acceptance(task, L), ["Prices in dollars", L["new_page_checklist"]])
        self.assertEqual(render_report.task_acceptance({"acceptance": ["x"]}, L), ["x"])
        self.assertEqual(render_report.task_acceptance({"creates_page": "yes"}, L), [])   # only a real true
        d = {"tasks": [task]}
        self.assertIn("self-referencing canonical", render_report.render_md(d, L))
        self.assertIn("self-referencing canonical", render_report.render_html(d, L)[0])
        self.assertIn("self-referencing canonical", render_report.render_csv(d, L))
        self.assertEqual(render_report.render_md(d, L).count("self-referencing canonical"), 1)


class ContentBasisTests(unittest.TestCase):
    REPORT = {"scores": [{"key": "technical", "area": "Technical SEO"}],
              "weaknesses": [{"title": "x", "severity": "low", "area_key": "technical"}]}

    @staticmethod
    def crawl(*words):
        return {"pages": [{"title": "t", "word_count": w} for w in words]}

    def test_thresholds(self):
        cb = render_report.content_basis
        self.assertFalse(cb(self.crawl(52))["sufficient"])            # one-page stub
        self.assertTrue(cb(self.crawl(800))["sufficient"])            # real one-page landing
        self.assertFalse(cb(self.crawl(40, 30, 50, 900))["sufficient"])  # mostly empty pages
        self.assertTrue(cb(self.crawl(600, 700, 90, 1200))["sufficient"])
        self.assertFalse(cb({"pages": []})["sufficient"])

    def test_readiness_not_scored_when_thin(self):
        thin = dict(self.REPORT, _content_basis=render_report.content_basis(self.crawl(52)))
        _, readiness, warnings = render_report.compute_scores(thin)
        self.assertIsNone(readiness)
        self.assertTrue(any("not scored" in w for w in warnings))
        body, _ = render_report.render_html(thin, render_report.DEFAULT_LABELS)
        self.assertIn("52 words on 1 page", body)
        self.assertIn(render_report.DEFAULT_LABELS["scores_caveat"], body)
        md = render_report.render_md(thin, render_report.DEFAULT_LABELS)
        self.assertIn(render_report.DEFAULT_LABELS["not_scored"], md)

    def test_readiness_scored_without_crawl_or_when_enough(self):
        self.assertEqual(render_report.compute_scores(self.REPORT)[1], 98)
        ok = dict(self.REPORT, _content_basis=render_report.content_basis(self.crawl(900)))
        self.assertEqual(render_report.compute_scores(ok)[1], 98)


class HreflangCodeAndCanonicalTests(unittest.TestCase):
    key = staticmethod(lambda u: (u or "").rstrip("/").lower())
    same = staticmethod(lambda u: "example.com" in u)

    def test_iso_codes(self):
        ok = ("en", "en-GB", "uk", "uk-UA", "zh-Hant-TW", "es-419", "x-default", "fil")
        for code in ok:
            with self.subTest(code=code):
                self.assertIsNone(extras.hreflang_code_problem(code))
        self.assertIn("GB", extras.hreflang_code_problem("en-UK"))
        self.assertIn("'uk'", extras.hreflang_code_problem("ua"))
        self.assertIsNotNone(extras.hreflang_code_problem("english"))

    def test_canonical_conflicts(self):
        en, uk, de_at, de_de = ("https://example.com/en/", "https://example.com/uk/",
                                "https://example.com/de-at/", "https://example.com/de-de/")
        alts = [("en", en), ("uk", uk), ("de-AT", de_at), ("de-DE", de_de)]

        def page(url, canon, lang):
            return {"url": url, "final_url": url, "title": "t", "status": 200, "lang": lang, "canonical": [canon],
                    "hreflang": [{"hreflang": c, "href": h} for c, h in alts]}
        pages = [page(en, en, "en"), page(uk, en, "uk"), page(de_at, de_de, "de"), page(de_de, de_de, "de"),
                 page("https://example.com/x/", "https://example.com/other/", "en")]
        counts = extras.hreflang_check(pages, {}, self.key, self.same)["issue_counts"]
        self.assertEqual(counts.get("cross_locale_canonical"), 1)      # uk -> en
        self.assertEqual(counts.get("canonical_not_in_set"), 1)        # /x/ -> /other/
        # de-AT -> de-DE (same language) is an allowed regional consolidation


class ArchitectureTests(unittest.TestCase):
    def test_depth_orphans_and_aliases(self):
        edges = {"h": ["a", "b-old"], "a": ["c"], "b": ["h"], "c": ["d"], "d": ["e"]}
        arch = extras.architecture("h", edges, {"b-old": "b"}, {"h", "a", "b", "c", "d"},
                                   ["h", "a", "b", "c", "d", "e", "lonely"])
        self.assertEqual(arch["depth_distribution"], {"0": 1, "1": 2, "2": 1, "3": 1, "4": 1})
        self.assertEqual(arch["pages_deeper_than_3_clicks"], ["e"])
        self.assertEqual(arch["sitemap_urls_not_linked"], ["lonely"])
        self.assertEqual(arch["crawled_not_reachable_from_home"], [])
        self.assertEqual(arch["sitemap_coverage"], 0.71)

    def test_cannibalization(self):
        def p(url, title, h1=""):
            return {"url": url, "title": title, "headings": [{"level": 1, "text": h1}] if h1 else []}
        pages = [p("/a", "Braces cost in Los Angeles | Clinic"), p("/b", "Cost of braces Los Angeles | Clinic"),
                 p("/c", "Invisalign for teens | Clinic"), p("/d", "Kids orthodontics | Clinic", "Our team"),
                 p("/e", "Emergency care | Clinic", "Our team")]
        found = {tuple(x["pages"]): x["reason"] for x in extras.cannibalization(pages)}
        self.assertEqual(found, {("/a", "/b"): "similar titles", ("/d", "/e"): "same H1"})


class ProposalTests(unittest.TestCase):
    D = {"tasks": [{"id": "T2", "title": "Rewrite titles", "wave": "now",
                    "proposals": [{"page": "https://example.com/a", "current": "Home | A | B",
                                   "proposed": "=cmd() <b>x</b>", "reason": "pipe | inside"}]}]}

    def test_markdown_table_cells_are_escaped(self):
        md = render_report.render_md(self.D, render_report.DEFAULT_LABELS)
        row = next(line for line in md.splitlines() if "example.com/a" in line)
        self.assertEqual(row.count("|") - row.count("\\|"), 5)       # 4 cells, pipes inside escaped
        self.assertNotIn("<b>", md)

    def test_html_and_csv(self):
        body, _ = render_report.render_html(self.D, render_report.DEFAULT_LABELS)
        self.assertNotIn("<b>x", body)
        import csv
        import io
        rows = list(csv.reader(io.StringIO(render_report.render_proposals_csv(self.D, render_report.DEFAULT_LABELS))))
        self.assertEqual(rows[1][:4], ["T2", "https://example.com/a", "Home | A | B", "'=cmd() <b>x</b>"])
        self.assertEqual(rows[1][5], "")
        self.assertIsNone(render_report.render_proposals_csv({"tasks": [{"id": "T1"}]}, render_report.DEFAULT_LABELS))


if __name__ == "__main__":
    unittest.main()
