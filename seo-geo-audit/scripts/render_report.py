#!/usr/bin/env python3
"""Render report.json into report.html, a developer-ready tz.md and tasks.csv.

Usage:
    python -I render_report.py audits/<dir>/report.json --out-dir audits/<dir>

Security: every value is HTML-escaped; links are emitted only for http(s) URLs
and carry rel="noopener noreferrer nofollow"; the page ships a strict CSP with
no scripts, no external resources and no forms. In CSV, cells that a
spreadsheet could read as a formula are prefixed with an apostrophe. In Markdown, raw HTML, links,
images and stray backticks outside code are escaped, line breaks inside values
are flattened, and code fences are sized so content cannot break out. All
parsing of untrusted text is linear-time (no backtracking regexes).
Area scores, "Site readiness" and "Real visibility" are computed here from the
weaknesses and live checks (references/report-spec.md section 2), so every
number in the report can be traced back to its inputs.
See references/report-spec.md for the report.json schema.
"""

from __future__ import annotations

import argparse
import csv
import html
import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "..", "assets", "report-template.html")

DEFAULT_LABELS = {
    "report_title": "SEO & GEO/AEO audit",
    "eyebrow": "Website audit",
    "audit_date": "Audit date",
    "pages_analyzed": "Pages analysed",
    "platform": "Platform",
    "summary": "Executive summary",
    "scores": "Scores by area",
    "overall": "Overall",
    "readiness": "Site readiness",
    "readiness_hint": "How well the site itself is built for search and AI engines (weighted average of the area scores).",
    "visibility": "Real visibility",
    "visibility_hint": "How often AI and search answers name or cite the business for non-brand queries.",
    "visibility_basis": "{hits} of {total} non-brand checks mention or cite the business",
    "not_measured": "not measured",
    "not_scored": "not scored",
    "readiness_insufficient": "Not scored: the crawler saw only {words} words on {pages} page(s). Area scores are 100 minus the problems found, so a nearly empty site would look good. Check that the URL is the real site and that its content is not loaded only by JavaScript.",
    "scores_caveat": "Too little content was crawled for these numbers to mean much; read the deductions, not the totals.",
    "content_too_thin": "too little content to score",
    "deductions": "Deductions",
    "no_deductions": "No issues found in this area",
    "entity": "Entity and listings",
    "site_nap": "On the site",
    "source": "Source",
    "name": "Name",
    "address": "Address",
    "phone": "Phone",
    "rating": "Rating",
    "reviews": "Reviews",
    "claims_gap": "Facts found elsewhere but not on the site",
    "claim": "Fact",
    "found_on": "Found on",
    "on_site": "On the site",
    "match_ok": "matches",
    "match_mismatch": "differs",
    "match_missing": "missing",
    "benchmark": "Side-by-side comparison",
    "metric": "Metric",
    "bench_note": "Presence checks use every crawled page. Totals and averages use the first {n} pages of each site.",
    "client": "client",
    "none": "none",
    "bm_pages_analyzed": "Pages analysed",
    "bm_maps_rating": "Google Maps rating",
    "bm_maps_reviews": "Google Maps reviews",
    "bm_ai_mentions": "Named in AI answers (checks)",
    "bm_org_schema": "Organization/LocalBusiness schema",
    "bm_schema_types": "Schema types",
    "bm_faq": "FAQ content",
    "bm_price_pages": "Price page",
    "bm_reviews_markup": "Rating/review markup",
    "bm_home_words": "Homepage words",
    "bm_avg_words": "Average words per page",
    "bm_question_headings": "Question-style headings",
    "bm_search_bots_blocked": "AI/search bots blocked",
    "bm_llms_txt": "llms.txt",
    "bm_canonical_pct": "Pages with canonical, %",
    "bm_avg_ttfb_ms": "Average TTFB, ms",
    "bm_home_html_kb": "Homepage HTML, KB",
    "bm_profile_links": "Profile/sameAs links",
    "bm_sanity_flags": "Data quality flags",
    "changes": "Changes since the previous audit",
    "since": "since",
    "before": "Before",
    "after": "Now",
    "fixed": "Fixed",
    "new_issues": "New issues",
    "still_open": "Still open",
    "check_state_cited": "cited",
    "check_state_yes": "named",
    "check_state_partial": "partly",
    "check_state_no": "absent",
    "check_state_na": "n/a",
    "site_metrics": "Site metrics",
    "cm_pages_analyzed": "Pages analysed",
    "cm_pages_without_canonical": "Pages without canonical",
    "cm_pages_missing_description": "Pages without meta description",
    "cm_pages_with_duplicate_description": "Pages with a duplicate description",
    "cm_pages_with_duplicate_title": "Pages with a duplicate title",
    "cm_pages_without_h1": "Pages without H1",
    "cm_structured_data_types": "JSON-LD types",
    "cm_images_missing_alt": "Images without alt",
    "cm_avg_ttfb_ms": "Average TTFB, ms",
    "cm_llms_txt": "llms.txt",
    "cm_sitemap_urls": "URLs in sitemap",
    "cm_sanity_flags": "Data quality flags",
    "gaps": "Content gaps",
    "gaps_counts": "{covered} of {total} queries have a matching page, {weak} only partly, {missing} have none",
    "cluster": "Cluster",
    "queries": "Queries",
    "covered": "covered",
    "weak": "partly",
    "missing": "missing",
    "popularity": "Popularity",
    "best_page": "Closest page",
    "url_only": "URL only, not crawled",
    "missing_queries": "Queries without a matching page",
    "weak_queries": "Queries covered only partly",
    "competitor_topics": "Competitor topics the site doesn't cover",
    "topic": "Topic",
    "gaps_note": "Lexical matching of word stems against titles, headings, URLs and text of the crawled pages: a list of leads to review, not a verdict.",
    "gsc": "Google Search: impressions and clicks (Search Console)",
    "gsc_period": "Period",
    "gsc_totals": "{clicks} clicks, {impressions} impressions, CTR {ctr}%, average position {position}",
    "gsc_note": "Source: the site's own Search Console export. Google hides rare queries and exports at most 1000 rows per table, so tables add up to less than the totals.",
    "gsc_brand_split": "Clicks from the listed queries: {brand} with the brand name, {non_brand} without",
    "gsc_clicks": "Clicks",
    "gsc_impressions": "Impressions",
    "gsc_ctr": "CTR, %",
    "gsc_position": "Position",
    "gsc_site_ctr": "Site's usual CTR here, %",
    "gsc_thin_data": "little data",
    "gsc_low_ctr": "In the top 10 but rarely clicked",
    "gsc_near_top10": "Close to the first page (positions 11-20)",
    "gsc_far": "Shown below position 20",
    "gsc_top_pages": "Pages with the most clicks",
    "gsc_pages_without_clicks": "Pages shown but never clicked",
    "gsc_languages": "By language version",
    "gsc_sections": "By site section",
    "gsc_url_variants": "One page shown under several addresses",
    "gsc_competing_pages": "Several pages shown for one query",
    "gsc_no_impressions": "Known pages without impressions in this period",
    "gsc_indexing": "Indexing",
    "gsc_indexed": "Indexed",
    "gsc_not_indexed": "Not indexed",
    "gsc_comparison": "Google Search: before and after",
    "gsc_comparison_note": "The difference between periods also includes seasonality, Google updates and competitors, not only the changes made on the site.",
    "gsc_per_day": "per day",
    "gsc_targets": "Target queries",
    "gsc_targets_note": "A dash means the query is not in the export: no impressions, or Google hid it.",
    "gsc_improved": "Queries that grew",
    "gsc_declined": "Queries that fell",
    "gsc_only_now": "Queries only in the current period",
    "gsc_only_before": "Queries only in the previous period",
    "gsc_w_dates_unknown": "Period dates are missing from an export, so equal length cannot be confirmed.",
    "gsc_w_different_length": "The periods have different lengths: compare the values per day.",
    "gsc_w_periods_swapped": "The current period starts before the previous one: the exports may be swapped.",
    "gsc_w_periods_overlap": "The periods overlap.",
    "gsc_w_filters_differ": "The exports were made with different filters.",
    "gsc_w_sources_differ": "The totals come from different tables and are not directly comparable.",
    "gsc_w_small_numbers": "Fewer than 100 clicks in a period: small changes may be chance.",
    "new_page_checklist": "New page is findable: linked from at least 3 relevant pages with descriptive anchors; unique title and description; one H1 in line with the title; self-referencing canonical; listed in the XML sitemap; structured data where the page type supports it; main content in the server HTML; indexable (no noindex, not blocked in robots.txt); a clear call or booking path",
    "proposals": "Proposed changes",
    "current": "Current",
    "proposed": "Proposed",
    "reason": "Reason",
    "approved": "Approved",
    "status": "Status",
    "status_note": "Status note",
    "status_open": "open",
    "status_fixed": "fixed",
    "status_partial": "partly fixed",
    "status_unchanged": "unchanged",
    "status_unknown": "not determined",
    "evidence_repro": "Evidence and steps to reproduce",
    "impact": "Impact",
    "task_status": "Status of the previous tasks",
    "cm_analytics_tools": "Analytics tools detected",
    "cm_pages_without_tracking": "Pages without tracking code",
    "cm_forms_without_spam_protection": "Forms without visible spam protection",
    "cm_images_over_200kb": "Images over 200 KB (sample)",
    "cm_hreflang_issues": "hreflang issues",
    "cm_internal_links_broken": "Broken internal links (sample)",
    "cm_external_links_broken": "Broken external links (sample)",
    "wave": "Wave",
    "priority": "Priority",
    "task_title": "Task",
    "strengths": "Strengths",
    "weaknesses": "Weaknesses",
    "tasks": "Action plan (technical brief)",
    "wave_now": "Do now (quick wins, 1-7 days)",
    "wave_30d": "Next 30 days",
    "wave_strategic": "Strategic (1-3 months)",
    "geo": "Visibility in AI answers (live checks)",
    "engine": "Engine",
    "query": "Query",
    "mentioned": "Brand mentioned",
    "cited": "Site cited",
    "competitors_named": "Named instead",
    "note": "Note",
    "competitors": "Competitor comparison",
    "better_at": "They do better",
    "worse_at": "Client does better",
    "limitations": "Limitations and assumptions",
    "data_sources": "Data sources",
    "why": "Why",
    "steps": "What to do",
    "code": "Example",
    "acceptance": "Done when",
    "effort": "Effort",
    "owner": "Owner",
    "area": "Area",
    "pages": "Pages",
    "evidence": "Evidence",
    "yes": "yes",
    "no": "no",
    "partial": "partly",
    "severity_critical": "critical",
    "severity_high": "high",
    "severity_medium": "medium",
    "severity_low": "low",
    "generated_by": "Generated with the open-source seo-geo-audit skill. Passive, read-only checks; "
                    "AI answers are a point-in-time snapshot and vary by user, location and time.",
}

WAVES = [("now", "wave_now"), ("30d", "wave_30d"), ("strategic", "wave_strategic")]
SEVERITIES = ("critical", "high", "medium", "low")
DEDUCTION = {"critical": 25, "high": 12, "medium": 6, "low": 2}
AREA_WEIGHT = {"technical": 1.5, "geo": 1.5}
VISIBILITY_KEYS = ("visibility", "ai_visibility")  # measured by live checks, not by deductions
NON_BRAND = ("non_brand", "nonbrand", "generic")
MIN_VISIBILITY_CHECKS = 3
BENCH_METRICS = ("pages_analyzed", "maps_rating", "maps_reviews", "ai_mentions", "org_schema", "schema_types",
                 "faq", "price_pages", "reviews_markup", "home_words", "avg_words", "question_headings",
                 "search_bots_blocked", "llms_txt", "canonical_pct", "avg_ttfb_ms", "home_html_kb",
                 "profile_links", "sanity_flags")
BENCH_EXTRA = ("maps_rating", "maps_reviews", "ai_mentions")  # filled in by the agent via benchmark_extra
MAX_SIDECAR_BYTES = 8 * 1024 * 1024
MAX_CRAWL_BYTES = 64 * 1024 * 1024
MIN_TOTAL_WORDS = 300    # below this the site has too little text to score
MIN_MEDIAN_WORDS = 100   # with 3+ pages: most pages nearly empty (stubs or JavaScript-only content)
SIDECARS = (("benchmark", "benchmark.json"), ("changes", "changes.json"), ("gaps", "gaps.json"),
            ("gsc", "gsc.json"))
CSV_FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "\uff1d", "\uff0b", "\uff0d", "\uff20")
URL_RX = re.compile(r"^https?://[^\s<>\"'`\\]+$", re.I)
LANG_RX = re.compile(r"^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})?$")
CTRL_RX = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def s(value) -> str:
    """Coerce to a clean string (no control characters)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    return CTRL_RX.sub("", str(value))


def e(value) -> str:
    return html.escape(s(value), quote=True)


def as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def link(url, text=None) -> str:
    u = s(url).strip()
    if URL_RX.match(u):
        return f'<a href="{e(u)}" rel="noopener noreferrer nofollow" target="_blank">{e(text or u)}</a>'
    return e(text or u)


def score_class(n: int) -> str:
    return "s-good" if n >= 80 else ("s-ok" if n >= 50 else "s-bad")


def clamp_score(v) -> int | None:
    try:
        return max(0, min(100, int(round(float(v)))))
    except (TypeError, ValueError):
        return None


def norm_sev(v) -> str:
    v = s(v).lower()
    return v if v in SEVERITIES else "medium"


def half_up(x: float) -> int:
    return int(x + 0.5)


def norm_key(v) -> str:
    return s(v).strip().lower().replace("-", "_").replace(" ", "_")


def mention(v) -> str | None:
    key = s(v).strip().lower()
    if v is True or key in ("true", "yes"):
        return "yes"
    if v is False or key in ("false", "no"):
        return "no"
    if key in ("partial", "partly"):
        return "partial"
    return None  # not checked / engine unavailable


def weakness_matches(w: dict, sc: dict) -> bool:
    key = norm_key(sc.get("key"))
    if key and norm_key(w.get("area_key")) == key:
        return True
    area = s(sc.get("area")).strip()
    return bool(area) and s(w.get("area")).strip() == area


def content_basis(crawl: dict) -> dict:
    """How much text the crawl saw. Too little makes deduction-based scores meaningless."""
    pages = [p for p in as_list(crawl.get("pages")) if isinstance(p, dict) and "title" in p]
    words = sorted(max(0, int(p.get("word_count") or 0)) for p in pages)
    total = sum(words)
    median = words[len(words) // 2] if words else 0
    sufficient = total >= MIN_TOTAL_WORDS and not (len(words) >= 3 and median < MIN_MEDIAN_WORDS)
    return {"pages": len(words), "words": total, "median_words": median, "sufficient": sufficient}


def compute_scores(d: dict) -> tuple[list[dict], int | None, list[str]]:
    """Area scores from weakness deductions, plus the weighted site-readiness score."""
    weaknesses = [w for w in as_list(d.get("weaknesses")) if isinstance(w, dict)]
    out, warnings = [], []
    for sc in as_list(d.get("scores")):
        if not isinstance(sc, dict):
            continue
        key = norm_key(sc.get("key"))
        deds = [{"severity": norm_sev(w.get("severity")), "points": DEDUCTION[norm_sev(w.get("severity"))],
                 "title": w.get("title")} for w in weaknesses if weakness_matches(w, sc)]
        deds.sort(key=lambda x: -x["points"])
        score = max(0, 100 - sum(x["points"] for x in deds))
        stated = clamp_score(sc.get("score"))
        if stated is not None and stated != score and key not in VISIBILITY_KEYS:
            warnings.append(f'area "{s(sc.get("area"))}": stated score {stated} replaced by computed {score} '
                            f'(100 minus {len(deds)} deduction(s))')
        out.append(dict(sc, key=key, score=score, deductions=deds))
    rated = [x for x in out if x["key"] not in VISIBILITY_KEYS]
    readiness = None
    if rated:
        total_w = sum(AREA_WEIGHT.get(x["key"], 1.0) for x in rated)
        readiness = half_up(sum(x["score"] * AREA_WEIGHT.get(x["key"], 1.0) for x in rated) / total_w)
    basis = d.get("_content_basis")
    if readiness is not None and isinstance(basis, dict) and not basis.get("sufficient", True):
        warnings.append(f"site readiness not scored: only {basis.get('words')} words on {basis.get('pages')} "
                        f"page(s) were crawled (need {MIN_TOTAL_WORDS}+ words, median {MIN_MEDIAN_WORDS}+ per page)")
        readiness = None
    unmatched = [s(w.get("title")) for w in weaknesses
                 if norm_key(w.get("area_key")) not in VISIBILITY_KEYS
                 and not any(weakness_matches(w, x) for x in out)]
    if out and unmatched:
        warnings.append(f"{len(unmatched)} weakness(es) match no scored area and deduct nothing: "
                        + "; ".join(unmatched[:5]))
    return out, readiness, warnings


def compute_visibility(d: dict) -> dict:
    """Real visibility from non-brand live checks: cited 1, named 0.6, partly 0.3, absent 0."""
    checks = [c for c in as_list((d.get("geo_visibility") or {}).get("checks")) if isinstance(c, dict)]
    points = []
    for c in checks:
        if norm_key(c.get("query_type")) not in NON_BRAND:
            continue
        m = mention(c.get("mentioned"))
        cited = bool(URL_RX.match(s(c.get("cited_url")).strip()))
        if cited:
            points.append(1.0)
        elif m is not None:
            points.append({"yes": 0.6, "partial": 0.3, "no": 0.0}[m])
    hits = sum(1 for p in points if p > 0)
    score = half_up(100 * sum(points) / len(points)) if len(points) >= MIN_VISIBILITY_CHECKS else None
    return {"score": score, "hits": hits, "total": len(points)}


def norm_prio(v) -> str:
    v = s(v).upper()
    return v if v in ("P1", "P2", "P3") else "P2"


def yes_no(v, L) -> str:
    key = s(v).lower()
    if v is True or key in ("true", "yes"):
        return f'<span class="tag yes">{e(L["yes"])}</span>'
    if v is False or key in ("false", "no"):
        return f'<span class="tag no">{e(L["no"])}</span>'
    if key in ("partial", "partly"):
        return f'<span class="tag partial">{e(L["partial"])}</span>'
    return e(v)


# ----------------------------------------------------------------------------- HTML

def match_tag(v, L) -> str:
    key = s(v).strip().lower()
    if key in ("ok", "match", "matches", "true", "yes"):
        return f'<span class="tag yes">{e(L["match_ok"])}</span>'
    if key in ("mismatch", "differs", "different", "wrong", "false", "no"):
        return f'<span class="tag no">{e(L["match_mismatch"])}</span>'
    if key in ("missing", "none", "absent"):
        return f'<span class="tag partial">{e(L["match_missing"])}</span>'
    return e(v)


def bench_cell(key: str, v, L) -> str:
    if v is None or v == "":
        return '<span class="muted">&mdash;</span>'
    if isinstance(v, bool):
        return yes_no(v, L)
    if isinstance(v, list):
        if not v:
            return yes_no(False, L) if key == "price_pages" else f'<span class="muted">{e(L["none"])}</span>'
        if key == "price_pages":
            return "<br>".join(link(u) for u in v[:2])
        return e(", ".join(s(x) for x in v[:15]))
    return e(v)


def num_or_dash(v) -> str:
    if v is None or v == "":
        return '<span class="muted">&mdash;</span>'
    if isinstance(v, bool):
        return '<span class="tag yes">&#10003;</span>' if v else '<span class="tag no">&#10007;</span>'
    return e(v)


def delta_tag(before, after, higher_is_better=True) -> str:
    if not isinstance(before, (int, float)) or not isinstance(after, (int, float)) \
            or isinstance(before, bool) or isinstance(after, bool) or before == after:
        return ""
    diff = round(after - before, 2)
    good = (diff > 0) == higher_is_better
    sign = "+" if diff > 0 else "&minus;"
    return f' <span class="tag {"yes" if good else "no"}">{sign}{e(abs(diff))}</span>'


STATUS_KEYS = ("open", "fixed", "partial", "unchanged", "unknown")
STATUS_CLASS = {"open": "", "fixed": "fixed", "partial": "partial", "unchanged": "unchanged", "unknown": ""}
WORD_RX = re.compile(r"\w+", re.UNICODE)


def titles_similar(a, b, threshold: float = 0.5) -> bool:
    ta = {w[:6] for w in WORD_RX.findall(s(a).lower()) if len(w) > 2}
    tb = {w[:6] for w in WORD_RX.findall(s(b).lower()) if len(w) > 2}
    return bool(ta and tb) and len(ta & tb) / len(ta | tb) >= threshold


def task_status(task: dict, changes) -> tuple[str | None, str]:
    """Status of a task: its own `status`, else the one compare.py computed for the same id and title."""
    own = norm_key(task.get("status"))
    if own in STATUS_KEYS:
        return own, s(task.get("status_note"))
    if isinstance(changes, dict):
        for x in as_list(changes.get("tasks")):
            if isinstance(x, dict) and s(x.get("id")) == s(task.get("id")) \
                    and titles_similar(x.get("title"), task.get("title")) and norm_key(x.get("status")) in STATUS_KEYS:
                return norm_key(x.get("status")), s(x.get("note"))
    return None, ""


def task_acceptance(task: dict, L: dict) -> list:
    """Acceptance criteria; a task with "creates_page": true also gets the standard new-page checklist."""
    acc = [x for x in as_list(task.get("acceptance")) if s(x)]
    if task.get("creates_page") is True and L["new_page_checklist"] not in acc:
        acc.append(L["new_page_checklist"])
    return acc


def task_proposals(task: dict) -> list[dict]:
    """Line-by-line changes for bulk title/description/heading tasks: page, current, proposed, reason."""
    return [x for x in as_list(task.get("proposals")) if isinstance(x, dict)][:200]


def status_tag(status: str | None, L) -> str:
    if status not in STATUS_KEYS:
        return ""
    cls = STATUS_CLASS[status]
    return f'<span class="tag {cls}">{e(L["status_" + status])}</span>'


LOWER_IS_BETTER = {"pages_without_tracking", "forms_without_spam_protection", "images_over_200kb",
                   "hreflang_issues", "internal_links_broken", "external_links_broken",
                   "pages_without_canonical", "pages_missing_description", "pages_with_duplicate_description",
                   "pages_with_duplicate_title", "pages_without_h1", "images_missing_alt", "avg_ttfb_ms",
                   "sanity_flags"}


def render_changes(ch: dict, L: dict) -> str:
    prev = ch.get("previous") if isinstance(ch.get("previous"), dict) else {}
    out = [f'<h2>{e(L["changes"])}{" (" + e(prev.get("audit_date")) + ")" if prev.get("audit_date") else ""}</h2>']
    areas = [a for a in as_list(ch.get("areas")) if isinstance(a, dict)]
    cur = ch.get("current") if isinstance(ch.get("current"), dict) else {}
    rows = [(L["readiness"], prev.get("readiness"), cur.get("readiness")),
            (L["visibility"], prev.get("visibility"), cur.get("visibility"))]
    rows += [(a.get("area"), a.get("before"), a.get("after")) for a in areas]
    out.append(f'<div class="table-wrap"><table><thead><tr><th>{e(L["area"])}</th><th>{e(L["before"])}</th>'
               f'<th>{e(L["after"])}</th></tr></thead><tbody>')
    for name, b, a in rows:
        out.append(f'<tr><td>{e(name)}</td><td>{num_or_dash(b)}</td><td>{num_or_dash(a)}{delta_tag(b, a)}</td></tr>')
    out.append("</tbody></table></div>")
    w = ch.get("weaknesses") if isinstance(ch.get("weaknesses"), dict) else {}
    out.append('<div class="changes">')
    for key, label, cls in (("fixed", "fixed", "good"), ("new", "new_issues", "sev-high"),
                            ("still_open", "still_open", "")):
        items = [x for x in as_list(w.get(key)) if isinstance(x, dict)]
        out.append(f'<div class="card item {cls}"><h3>{e(L[label])}: {len(items)}</h3><ul>')
        for x in items[:30]:
            sev = norm_sev(x.get("severity"))
            out.append(f'<li><span class="tag {sev}">{e(L["severity_" + sev])}</span>{e(x.get("title"))}</li>')
        out.append("</ul></div>")
    out.append("</div>")
    ptasks = [x for x in as_list(ch.get("tasks")) if isinstance(x, dict)]
    if ptasks:
        out.append(f'<h3 class="sub">{e(L["task_status"])}</h3><div class="table-wrap"><table><thead><tr>'
                   f'<th>ID</th><th>{e(L["task_title"])}</th><th>{e(L["status"])}</th><th>{e(L["status_note"])}</th>'
                   '</tr></thead><tbody>')
        for x in ptasks[:60]:
            sv = norm_key(x.get("status"))
            out.append(f'<tr><td>{e(x.get("id"))}</td><td>{e(x.get("title"))}</td>'
                       f'<td>{status_tag(sv if sv in STATUS_KEYS else "unknown", L)}</td><td>{e(x.get("note"))}</td></tr>')
        out.append("</tbody></table></div>")
    checks = [c for c in as_list(ch.get("checks")) if isinstance(c, dict)]
    if checks:
        def st(v):
            key = {"cited": "cited", "yes": "yes", "partial": "partial", "no": "no"}.get(s(v), "na")
            return e(L["check_state_" + key]) if v is not None else '<span class="muted">&mdash;</span>'
        out.append(f'<h3 class="sub">{e(L["geo"])}</h3><div class="table-wrap"><table><thead><tr>'
                   f'<th>{e(L["engine"])}</th><th>{e(L["query"])}</th><th>{e(L["before"])}</th>'
                   f'<th>{e(L["after"])}</th></tr></thead><tbody>')
        for c in checks[:40]:
            out.append(f'<tr><td>{e(c.get("engine"))}</td><td>{e(c.get("query"))}</td>'
                       f'<td>{st(c.get("before"))}</td><td>{st(c.get("after"))}</td></tr>')
        out.append("</tbody></table></div>")
    metrics = [m for m in as_list(ch.get("site_metrics")) if isinstance(m, dict) and s(m.get("metric"))]
    if metrics:
        out.append(f'<h3 class="sub">{e(L["site_metrics"])}</h3><div class="table-wrap"><table><thead><tr>'
                   f'<th>{e(L["metric"])}</th><th>{e(L["before"])}</th><th>{e(L["after"])}</th></tr></thead><tbody>')
        for m in metrics:
            key = s(m.get("metric"))
            label = L.get("cm_" + key, key)
            b, a = m.get("before"), m.get("after")
            out.append(f'<tr><td>{e(label)}</td><td>{num_or_dash(b)}</td>'
                       f'<td>{num_or_dash(a)}{delta_tag(b, a, key not in LOWER_IS_BETTER)}</td></tr>')
        out.append("</tbody></table></div>")
    return "".join(out)


def render_gaps(g: dict, comment, L: dict) -> str:
    counts = g.get("counts") if isinstance(g.get("counts"), dict) else {}
    total = g.get("queries_total") or 0
    topics = [x for x in as_list(g.get("competitor_topics_missing")) if isinstance(x, dict)]
    if not total and not topics:
        return ""
    out = [f'<h2>{e(L["gaps"])}</h2><div class="card">']
    if comment:
        out.append(f"<p>{e(comment)}</p>")
    if total:
        line = L["gaps_counts"]
        for k, v in (("covered", counts.get("covered", 0)), ("weak", counts.get("weak", 0)),
                     ("missing", counts.get("missing", 0)), ("total", total)):
            line = line.replace("{" + k + "}", str(int(v) if isinstance(v, (int, float)) else 0))
        out.append(f'<p class="basis">{e(line)}</p>')
    out.append(f'<p class="muted">{e(L["gaps_note"])}</p></div>')
    clusters = [c for c in as_list(g.get("clusters")) if isinstance(c, dict)]
    if clusters:
        out.append(f'<div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>{e(L["cluster"])}</th>'
                   f'<th>{e(L["queries"])}</th><th>{e(L["covered"])}</th><th>{e(L["weak"])}</th>'
                   f'<th>{e(L["missing"])}</th></tr></thead><tbody>')
        for c in clusters[:25]:
            out.append(f'<tr><td>{e(c.get("cluster"))}</td><td>{num_or_dash(c.get("queries"))}</td>'
                       f'<td>{num_or_dash(c.get("covered"))}</td><td>{num_or_dash(c.get("weak"))}</td>'
                       f'<td>{num_or_dash(c.get("missing"))}</td></tr>')
        out.append("</tbody></table></div>")
    for key, label in (("missing", "missing_queries"), ("weak", "weak_queries")):
        rows = [q for q in as_list(g.get(key)) if isinstance(q, dict)]
        if not rows:
            continue
        out.append(f'<h3 class="sub">{e(L[label])}</h3><div class="table-wrap"><table><thead><tr>'
                   f'<th>{e(L["query"])}</th><th>{e(L["cluster"])}</th><th>{e(L["popularity"])}</th>'
                   f'<th>{e(L["best_page"])}</th></tr></thead><tbody>')
        for q in rows[:30]:
            page = link(q.get("page")) if q.get("page") else '<span class="muted">&mdash;</span>'
            if q.get("url_only"):
                page += f' <span class="tag">{e(L["url_only"])}</span>'
            out.append(f'<tr><td>{e(q.get("query"))}</td><td>{e(q.get("cluster"))}</td>'
                       f'<td>{num_or_dash(q.get("popularity"))}</td><td>{page}</td></tr>')
        out.append("</tbody></table></div>")
    if topics:
        out.append(f'<h3 class="sub">{e(L["competitor_topics"])}</h3><div class="table-wrap"><table><thead><tr>'
                   f'<th>{e(L["topic"])}</th><th>{e(L["source"])}</th></tr></thead><tbody>')
        for x in topics[:30]:
            out.append(f'<tr><td>{e(x.get("topic"))}</td><td>{link(x.get("url"), x.get("source"))}</td></tr>')
        out.append("</tbody></table></div>")
    return "".join(out)


def gsc_table(rows, cols, L: dict, limit: int = 20) -> str:
    """cols: (label key, function row -> html cell)."""
    rows = [r for r in as_list(rows) if isinstance(r, dict)][:limit]
    if not rows:
        return ""
    return ('<div class="table-wrap"><table><thead><tr>' + "".join(f"<th>{e(L[k])}</th>" for k, _ in cols)
            + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td>{fn(r)}</td>" for _, fn in cols) + "</tr>" for r in rows)
            + "</tbody></table></div>")


def gsc_change(name: str):
    def cell(r):
        before, now = r.get(name + "_before"), r.get(name + "_now")
        return f"{num_or_dash(before)} &rarr; {num_or_dash(now)}{delta_tag(before, now, name != 'position')}"
    return cell


def render_gsc(g: dict, comment, L: dict) -> str:
    base = g.get("baseline") if isinstance(g.get("baseline"), dict) else {}
    tot = base.get("totals") if isinstance(base.get("totals"), dict) else {}
    idx = g.get("indexing") if isinstance(g.get("indexing"), dict) else {}
    if not tot and not idx:
        return ""
    out = [f'<h2>{e(L["gsc"])}</h2><div class="card">']
    if comment:
        out.append(f"<p>{e(comment)}</p>")
    per = base.get("period") if isinstance(base.get("period"), dict) else {}
    if per.get("start"):
        out.append(f'<p class="muted">{e(L["gsc_period"])}: {e(per.get("start"))} &ndash; {e(per.get("end"))}</p>')
    if tot:
        line = L["gsc_totals"]
        for k in ("clicks", "impressions", "ctr", "position"):
            line = line.replace("{" + k + "}", s(tot.get(k)) or "-")
        out.append(f'<p class="basis">{e(line)}</p>')
    split = g.get("brand_split")
    if isinstance(split, dict):
        line = L["gsc_brand_split"]
        for k in ("brand", "non_brand"):
            part = split.get(k) if isinstance(split.get(k), dict) else {}
            line = line.replace("{" + k + "}", s(part.get("clicks")) or "0")
        out.append(f"<p>{e(line)}</p>")
    out.append(f'<p class="muted">{e(L["gsc_note"])}</p></div>')

    def num(key):
        return lambda r: num_or_dash(r.get(key))

    def page(r):
        return link(r.get("page")) if r.get("page") else '<span class="muted">&mdash;</span>'

    def thin(r):
        tag = f' <span class="tag">{e(L["gsc_thin_data"])}</span>' if r.get("thin_data") else ""
        return e(r.get("query")) + tag
    metrics = [("gsc_clicks", num("clicks")), ("gsc_impressions", num("impressions")), ("gsc_position", num("position"))]
    opp = g.get("opportunities") if isinstance(g.get("opportunities"), dict) else {}
    has_page = any(isinstance(r, dict) and "page" in r for k in ("low_ctr", "near_top10", "far") for r in as_list(opp.get(k)))
    tail = [("best_page", page)] if has_page else []
    sections = [
        ("gsc_low_ctr", opp.get("low_ctr"), [("query", thin)] + metrics
         + [("gsc_ctr", num("ctr")), ("gsc_site_ctr", num("site_ctr"))] + tail),
        ("gsc_near_top10", opp.get("near_top10"), [("query", thin)] + metrics + tail),
        ("gsc_far", opp.get("far"), [("query", thin)] + metrics + tail),
        ("gsc_top_pages", g.get("top_pages"), [("pages", lambda r: link(r.get("key")))] + metrics),
        ("gsc_pages_without_clicks", g.get("pages_without_clicks"), [("pages", lambda r: link(r.get("key")))] + metrics),
        ("gsc_languages", g.get("languages"), [("gsc_languages", num("group")), ("pages", num("pages"))] + metrics),
        ("gsc_sections", g.get("sections"), [("gsc_sections", num("group")), ("pages", num("pages"))] + metrics),
        ("gsc_url_variants", g.get("url_variants"),
         [("pages", lambda r: "<br>".join(link(u) for u in as_list(r.get("urls"))[:10])),
          ("gsc_impressions", num("impressions"))]),
        ("gsc_competing_pages", g.get("competing_pages"),
         [("query", num("query")), ("pages", lambda r: "<br>".join(
             f'{link(p.get("page"))} ({num_or_dash(p.get("impressions"))})'
             for p in as_list(r.get("pages"))[:5] if isinstance(p, dict)))]),
    ]
    for label, rows, cols in sections:
        table = gsc_table(rows, cols, L)
        if table:
            out.append(f'<h3 class="sub">{e(L[label])}</h3>{table}')
    lonely = as_list(g.get("no_impressions"))
    if lonely:
        out.append(f'<h3 class="sub">{e(L["gsc_no_impressions"])}: {num_or_dash(g.get("no_impressions_total", len(lonely)))}'
                   '</h3><div class="card"><ul>' + "".join(f"<li>{link(u)}</li>" for u in lonely[:20]) + "</ul></div>")
    if idx:
        out.append(f'<h3 class="sub">{e(L["gsc_indexing"])}</h3><div class="card">')
        if "indexed" in idx:
            out.append(f'<p>{e(L["gsc_indexed"])}: {num_or_dash(idx.get("indexed"))}, {e(L["gsc_not_indexed"])}: '
                       f'{num_or_dash(idx.get("not_indexed"))} <span class="muted">{e(idx.get("date"))}</span></p>')
        reasons = [r for r in as_list(idx.get("reasons")) if isinstance(r, dict)]
        if reasons:
            out.append("<ul>" + "".join(f'<li>{e(r.get("reason"))}: {num_or_dash(r.get("pages"))}</li>'
                                        for r in reasons[:20]) + "</ul>")
        out.append("</div>")
    if isinstance(g.get("comparison"), dict):
        out.append(render_gsc_comparison(g["comparison"], L))
    return "".join(out)


def render_gsc_comparison(c: dict, L: dict) -> str:
    def sub(d, *keys):
        for k in keys:
            d = d.get(k) if isinstance(d, dict) else None
        return d if isinstance(d, dict) else {}
    out = [f'<h2>{e(L["gsc_comparison"])}</h2><div class="card">']
    before, now = sub(c, "periods", "previous"), sub(c, "periods", "current")
    if before.get("start") and now.get("start"):
        out.append(f'<p>{e(L["before"])}: {e(before["start"])} &ndash; {e(before.get("end"))}. '
                   f'{e(L["after"])}: {e(now["start"])} &ndash; {e(now.get("end"))}.</p>')
    for w in as_list(c.get("warnings")):
        out.append(f'<p><span class="tag medium">!</span>{e(L.get("gsc_w_" + s(w), w))}</p>')
    out.append(f'<p class="muted">{e(L["gsc_comparison_note"])}</p></div>')
    prev, cur = sub(c, "totals", "previous"), sub(c, "totals", "current")
    rows = [(L["gsc_clicks"], prev.get("clicks"), cur.get("clicks"), True),
            (L["gsc_impressions"], prev.get("impressions"), cur.get("impressions"), True),
            (f'{L["gsc_clicks"]} {L["gsc_per_day"]}', prev.get("clicks_per_day"), cur.get("clicks_per_day"), True),
            (f'{L["gsc_impressions"]} {L["gsc_per_day"]}', prev.get("impressions_per_day"),
             cur.get("impressions_per_day"), True),
            (L["gsc_ctr"], prev.get("ctr"), cur.get("ctr"), True),
            (L["gsc_position"], prev.get("position"), cur.get("position"), False),
            (L["gsc_indexed"], sub(c, "indexing", "previous").get("indexed"),
             sub(c, "indexing", "current").get("indexed"), True)]
    out.append(f'<div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>{e(L["metric"])}</th>'
               f'<th>{e(L["before"])}</th><th>{e(L["after"])}</th></tr></thead><tbody>')
    for name, a, b, up in rows:
        if a is not None or b is not None:
            out.append(f"<tr><td>{e(name)}</td><td>{num_or_dash(a)}</td><td>{num_or_dash(b)}{delta_tag(a, b, up)}</td></tr>")
    out.append("</tbody></table></div>")
    cols = [("query", lambda r: e(r.get("key"))), ("gsc_clicks", gsc_change("clicks")),
            ("gsc_impressions", gsc_change("impressions")), ("gsc_position", gsc_change("position"))]
    targets = gsc_table(c.get("targets"), cols, L, 200)
    if targets:
        out.append(f'<h3 class="sub">{e(L["gsc_targets"])}</h3>{targets}<p class="muted">{e(L["gsc_targets_note"])}</p>')
    for key in ("improved", "declined", "only_now", "only_before"):
        table = gsc_table(sub(c, "queries").get(key), cols, L, 15)
        if table:
            out.append(f'<h3 class="sub">{e(L["gsc_" + key])}</h3>{table}')
    return "".join(out)


def render_benchmark(bench: dict, extra: dict, L: dict) -> str:
    sites = [x for x in as_list(bench.get("sites")) if isinstance(x, dict)][:6]
    if len(sites) < 2:
        return ""
    extra = extra if isinstance(extra, dict) else {}
    cols = []
    for site in sites:
        m = dict(site.get("metrics") or {}) if isinstance(site.get("metrics"), dict) else {}
        add = extra.get(s(site.get("host")))
        if isinstance(add, dict):
            m.update({k: add[k] for k in BENCH_EXTRA if k in add})
        cols.append((site, m))
    rows = [k for k in BENCH_METRICS if any(k in m for _, m in cols)]
    out = [f'<h3 class="sub">{e(L["benchmark"])}</h3><div class="table-wrap"><table class="bench"><thead><tr>'
           f'<th>{e(L["metric"])}</th>']
    for site, _ in cols:
        mark = f' <span class="tag">{e(L["client"])}</span>' if site.get("role") == "client" else ""
        out.append(f'<th>{link(site.get("url"), site.get("host"))}{mark}</th>')
    out.append("</tr></thead><tbody>")
    for k in rows:
        out.append(f'<tr><td>{e(L["bm_" + k])}</td>'
                   + "".join(f'<td>{bench_cell(k, m.get(k), L)}</td>' for _, m in cols) + "</tr>")
    out.append("</tbody></table></div>")
    n = bench.get("pages_per_site")
    if isinstance(n, int) and n > 0:
        out.append(f'<p class="muted">{e(L["bench_note"].replace("{n}", str(n)))}</p>')
    return "".join(out)


def render_html(d: dict, L: dict) -> str:
    out = []
    site = d.get("site") or {}
    title = f'{L["report_title"]}: {s(site.get("name") or site.get("url"))}'
    out.append('<header class="top">')
    out.append(f'<div class="eyebrow">{e(L["eyebrow"])}</div>')
    out.append(f'<h1>{e(title)}</h1><div class="meta">')
    if site.get("url"):
        out.append(f'<span>{link(site["url"])}</span>')
    for key, lab in (("audit_date", "audit_date"), ("pages_analyzed", "pages_analyzed"), ("cms", "platform")):
        if site.get(key) not in (None, ""):
            out.append(f'<span>{e(L[lab])}: {e(site[key])}</span>')
    out.append("</div></header>")

    scores, readiness, _ = compute_scores(d)
    vis = compute_visibility(d)
    head = d.get("headline") if isinstance(d.get("headline"), dict) else {}
    tiles = []
    basis = d.get("_content_basis") if isinstance(d.get("_content_basis"), dict) else {}
    thin = bool(scores) and basis.get("sufficient") is False
    if readiness is not None:
        tiles.append(("readiness", readiness, ""))
    elif thin:
        tiles.append(("readiness", None, L["readiness_insufficient"].replace("{words}", str(basis.get("words", 0)))
                      .replace("{pages}", str(basis.get("pages", 0)))))
    if readiness is not None or thin or vis["total"]:
        basis = (L["visibility_basis"].replace("{hits}", str(vis["hits"])).replace("{total}", str(vis["total"]))
                 if vis["total"] else L["not_measured"])
        tiles.append(("visibility", vis["score"], basis))
    ch = d.get("changes") if isinstance(d.get("changes"), dict) else {}
    prev = ch.get("previous") if isinstance(ch.get("previous"), dict) else {}
    if tiles:
        out.append('<div class="headline">')
        for name, n, basis in tiles:
            cls = score_class(n) if n is not None else "s-na"
            num = str(n) if n is not None else "&mdash;"
            out.append(f'<div class="card score big {cls}"><div class="row"><h3>{e(L[name])}</h3>'
                       f'<span class="num">{num}</span></div>'
                       f'<div class="bar"><span style="width:{n or 0}%"></span></div>'
                       f'<p>{e(L[name + "_hint"])}</p>')
            if basis:
                out.append(f'<p class="basis">{e(basis)}</p>')
            delta = delta_tag(prev.get(name), n)
            if delta:
                out.append(f'<p class="basis">{delta} {e(L["since"])} {e(prev.get("audit_date"))}</p>')
            if head.get(name):
                out.append(f'<p class="comment">{e(head[name])}</p>')
            out.append("</div>")
        out.append("</div>")

    if ch:
        out.append(render_changes(ch, L))

    if d.get("summary"):
        out.append(f'<h2>{e(L["summary"])}</h2><div class="card summary">')
        for para in s(d["summary"]).split("\n\n"):
            out.append(f"<p>{e(para)}</p>")
        out.append("</div>")

    if isinstance(d.get("gsc"), dict):
        out.append(render_gsc(d["gsc"], d.get("gsc_summary"), L))

    if scores:
        out.append(f'<h2>{e(L["scores"])}</h2>')
        if thin:
            out.append(f'<p class="muted">{e(L["scores_caveat"])}</p>')
        out.append('<div class="scores">')
        for sc in scores:
            if sc["key"] in VISIBILITY_KEYS:
                continue  # shown as the "Real visibility" headline
            n = sc["score"]
            out.append(f'<div class="card score {score_class(n)}"><div class="row"><h3>{e(sc.get("area"))}</h3>'
                       f'<span class="num">{n}</span></div>'
                       f'<div class="bar"><span style="width:{n}%"></span></div>'
                       f'<p>{e(sc.get("comment"))}</p>')
            if sc["deductions"]:
                out.append(f'<details class="ded"><summary>{e(L["deductions"])}: '
                           f'&minus;{sum(x["points"] for x in sc["deductions"])}</summary><ul>')
                for x in sc["deductions"]:
                    out.append(f'<li><span class="pts">&minus;{x["points"]}</span>'
                               f'<span class="tag {x["severity"]}">{e(L["severity_" + x["severity"]])}</span>'
                               f'{e(x["title"])}</li>')
                out.append("</ul></details>")
            else:
                out.append(f'<p class="basis">{e(L["no_deductions"])}</p>')
            out.append("</div>")
        out.append("</div>")

    strengths = [x for x in as_list(d.get("strengths")) if isinstance(x, dict)]
    if strengths:
        out.append(f'<h2>{e(L["strengths"])}</h2><div class="list">')
        for it in strengths:
            out.append(f'<div class="card item good"><h3>{e(it.get("title"))}</h3><p>{e(it.get("detail"))}</p>')
            if it.get("evidence"):
                out.append(f'<div class="evidence">{e(L["evidence"])}: {e(it["evidence"])}</div>')
            out.append("</div>")
        out.append("</div>")

    weaknesses = [x for x in as_list(d.get("weaknesses")) if isinstance(x, dict)]
    if weaknesses:
        order = {k: i for i, k in enumerate(SEVERITIES)}
        weaknesses.sort(key=lambda w: order[norm_sev(w.get("severity"))])
        out.append(f'<h2>{e(L["weaknesses"])}</h2><div class="list">')
        for it in weaknesses:
            sev = norm_sev(it.get("severity"))
            out.append(f'<div class="card item sev-{sev}"><h3><span class="tag {sev}">{e(L["severity_" + sev])}</span>'
                       f'{e(it.get("title"))}</h3>')
            if it.get("area"):
                out.append(f'<p class="muted">{e(L["area"])}: {e(it["area"])}</p>')
            out.append(f'<p>{e(it.get("detail"))}</p>')
            if it.get("evidence"):
                out.append(f'<div class="evidence">{e(L["evidence"])}: {e(it["evidence"])}</div>')
            out.append("</div>")
        out.append("</div>")

    tasks = [x for x in as_list(d.get("tasks")) if isinstance(x, dict)]
    if tasks:
        out.append(f'<h2>{e(L["tasks"])}</h2>')
        for wave, lab in WAVES:
            wt = [t for t in tasks if s(t.get("wave")).lower() == wave]
            if not wt:
                continue
            out.append(f'<section class="wave"><h3>{e(L[lab])}</h3>')
            for t in wt:
                prio = norm_prio(t.get("priority"))
                opened = " open" if wave == "now" else ""
                st_key, st_note = task_status(t, d.get("changes"))
                st_html = status_tag(st_key, L)
                out.append(f'<details class="task"{opened}><summary><span class="tid">{e(t.get("id"))}</span>'
                           f'<span class="tag {prio.lower()}">{e(prio)}</span>'
                           f'<span class="ttl">{e(t.get("title"))}</span>'
                           f'<span class="tag">{e(L["effort"])}: {e(t.get("effort"))}</span>'
                           f'<span class="tag">{e(t.get("owner"))}</span>{st_html}</summary><div class="body">')
                if st_note:
                    out.append(f'<p class="muted">{e(L["status_note"])}: {e(st_note)}</p>')
                if t.get("area"):
                    out.append(f'<h4>{e(L["area"])}</h4><p>{e(t["area"])}</p>')
                if t.get("why"):
                    out.append(f'<h4>{e(L["why"])}</h4><p>{e(t["why"])}</p>')
                ev = [s(x) for x in as_list(t.get("evidence")) if s(x)]
                if ev:
                    out.append(f'<h4>{e(L["evidence_repro"])}</h4><ul>' + "".join(f"<li>{e(x)}</li>" for x in ev) + "</ul>")
                if t.get("impact"):
                    out.append(f'<h4>{e(L["impact"])}</h4><p>{e(t["impact"])}</p>')
                steps = as_list(t.get("steps"))
                if steps:
                    out.append(f'<h4>{e(L["steps"])}</h4><ol>' + "".join(f"<li>{e(x)}</li>" for x in steps) + "</ol>")
                if t.get("code"):
                    out.append(f'<h4>{e(L["code"])}</h4><pre><code>{e(t["code"])}</code></pre>')
                props = task_proposals(t)
                if props:
                    out.append(f'<h4>{e(L["proposals"])}</h4><div class="table-wrap"><table><thead><tr>'
                               f'<th>{e(L["pages"])}</th><th>{e(L["current"])}</th><th>{e(L["proposed"])}</th>'
                               f'<th>{e(L["reason"])}</th></tr></thead><tbody>')
                    for x in props[:60]:
                        out.append(f'<tr><td>{link(x.get("page"))}</td><td>{e(x.get("current"))}</td>'
                                   f'<td>{e(x.get("proposed"))}</td><td>{e(x.get("reason"))}</td></tr>')
                    out.append("</tbody></table></div>")
                acc = task_acceptance(t, L)
                if acc:
                    out.append(f'<h4>{e(L["acceptance"])}</h4><ul>' + "".join(f"<li>{e(x)}</li>" for x in acc) + "</ul>")
                pages = as_list(t.get("pages"))
                if pages:
                    out.append(f'<h4>{e(L["pages"])}</h4><ul>' + "".join(f"<li>{link(p)}</li>" for p in pages[:20]) + "</ul>")
                out.append("</div></details>")
            out.append("</section>")

    geo = d.get("geo_visibility") or {}
    checks = [x for x in as_list(geo.get("checks")) if isinstance(x, dict)]
    if geo.get("summary") or checks:
        out.append(f'<h2>{e(L["geo"])}</h2>')
        if geo.get("summary"):
            out.append(f'<div class="card"><p>{e(geo["summary"])}</p></div>')
        if checks:
            out.append('<div class="table-wrap" style="margin-top:12px"><table><thead><tr>'
                       f'<th>{e(L["engine"])}</th><th>{e(L["query"])}</th><th>{e(L["mentioned"])}</th>'
                       f'<th>{e(L["cited"])}</th><th>{e(L["competitors_named"])}</th><th>{e(L["note"])}</th>'
                       '</tr></thead><tbody>')
            for c in checks:
                cited = c.get("cited_url")
                cited_html = link(cited) if cited and URL_RX.match(s(cited)) else yes_no(cited, L)
                out.append(f'<tr><td>{e(c.get("engine"))}</td><td>{e(c.get("query"))}</td>'
                           f'<td>{yes_no(c.get("mentioned"), L)}</td><td>{cited_html}</td>'
                           f'<td>{e(", ".join(s(x) for x in as_list(c.get("competitors_named"))))}</td>'
                           f'<td>{e(c.get("note"))}</td></tr>')
            out.append("</tbody></table></div>")

    ent = d.get("entity") if isinstance(d.get("entity"), dict) else {}
    listings = [x for x in as_list(ent.get("listings")) if isinstance(x, dict)]
    claims = [x for x in as_list(ent.get("claims_gap")) if isinstance(x, dict)]
    if ent.get("summary") or listings or claims:
        out.append(f'<h2>{e(L["entity"])}</h2>')
        if ent.get("summary"):
            out.append(f'<div class="card"><p>{e(ent["summary"])}</p></div>')
        nap = ent.get("site_nap") if isinstance(ent.get("site_nap"), dict) else {}
        if listings or nap:
            out.append('<div class="table-wrap" style="margin-top:12px"><table><thead><tr>'
                       f'<th>{e(L["source"])}</th><th>{e(L["name"])}</th><th>{e(L["address"])}</th>'
                       f'<th>{e(L["phone"])}</th><th>{e(L["rating"])}</th><th>{e(L["reviews"])}</th>'
                       f'<th>{e(L["note"])}</th></tr></thead><tbody>')
            if nap:
                out.append(f'<tr class="nap"><td><strong>{e(L["site_nap"])}</strong></td><td>{e(nap.get("name"))}</td>'
                           f'<td>{e(nap.get("address"))}</td><td>{e(nap.get("phone"))}</td>'
                           f'<td></td><td></td><td></td></tr>')
            for x in listings:
                out.append(f'<tr><td>{link(x.get("url"), x.get("source"))}</td><td>{match_tag(x.get("name"), L)}</td>'
                           f'<td>{match_tag(x.get("address"), L)}</td><td>{match_tag(x.get("phone"), L)}</td>'
                           f'<td>{e(x.get("rating"))}</td><td>{e(x.get("reviews"))}</td><td>{e(x.get("note"))}</td></tr>')
            out.append("</tbody></table></div>")
        if claims:
            out.append(f'<h3 class="sub">{e(L["claims_gap"])}</h3><div class="table-wrap"><table><thead><tr>'
                       f'<th>{e(L["claim"])}</th><th>{e(L["found_on"])}</th><th>{e(L["on_site"])}</th>'
                       '</tr></thead><tbody>')
            for x in claims:
                out.append(f'<tr><td>{e(x.get("claim"))}</td><td>{link(x.get("url"), x.get("found_on")) if x.get("url") else e(x.get("found_on"))}</td>'
                           f'<td>{yes_no(x.get("on_site"), L)}</td></tr>')
            out.append("</tbody></table></div>")

    comps = [x for x in as_list(d.get("competitors")) if isinstance(x, dict)]
    bench_html = render_benchmark(d["benchmark"], d.get("benchmark_extra"), L) \
        if isinstance(d.get("benchmark"), dict) else ""
    if comps or bench_html:
        out.append(f'<h2>{e(L["competitors"])}</h2>')
        out.append(bench_html)
    if comps:
        out.append('<div class="list" style="margin-top:12px">')
        for c in comps:
            out.append(f'<div class="card"><h3>{e(c.get("name"))} <span class="muted">{link(c.get("url"))}</span></h3>')
            if c.get("notes"):
                out.append(f'<p>{e(c["notes"])}</p>')
            for key in ("better_at", "worse_at"):
                vals = as_list(c.get(key))
                if vals:
                    out.append(f'<p><strong>{e(L[key])}:</strong></p><ul>' + "".join(f"<li>{e(v)}</li>" for v in vals) + "</ul>")
            out.append("</div>")
        out.append("</div>")

    if isinstance(d.get("gaps"), dict):
        out.append(render_gaps(d["gaps"], d.get("gaps_summary"), L))

    for key in ("limitations", "data_sources"):
        vals = as_list(d.get(key))
        if vals:
            out.append(f'<h2>{e(L[key])}</h2><div class="card"><ul>' + "".join(f"<li>{e(v)}</li>" for v in vals) + "</ul></div>")

    out.append(f'<footer>{e(L["generated_by"])}</footer>')
    return "\n".join(out), title


# ----------------------------------------------------------------------------- Markdown

TICK_RUN = re.compile(r"`+")
MD_ESCAPES = {"\\": "\\\\", "`": "\\`", "[": "\\[", "]": "\\]", "<": "&lt;", ">": "&gt;"}


def code_spans(text: str) -> list[tuple[int, int]]:
    """(start, end) of inline code spans, CommonMark style, in linear time.

    A run of N backticks opens a span that closes at the next run of exactly N
    backticks; a run with no partner is literal text.
    """
    runs = [(m.start(), m.end()) for m in TICK_RUN.finditer(text)]
    partner: list[int | None] = [None] * len(runs)
    next_of_len: dict[int, int] = {}
    for i in range(len(runs) - 1, -1, -1):
        n = runs[i][1] - runs[i][0]
        partner[i] = next_of_len.get(n)
        next_of_len[n] = i
    spans, i = [], 0
    while i < len(runs):
        j = partner[i]
        if j is None:
            i += 1
            continue
        spans.append((runs[i][0], runs[j][1]))
        i = j + 1
    return spans


def _md_escape(chunk: str) -> str:
    return "".join(MD_ESCAPES.get(ch, ch) for ch in chunk)


def md_text(value) -> str:
    """Make untrusted text safe for one line of Markdown.

    Line breaks are flattened (no block-level constructs such as HTML blocks).
    Outside code spans, raw HTML, link/image brackets, backslashes and stray
    backticks are escaped, so the result's code spans are self-contained and
    stay safe when several values are joined on one line. Code spans are kept
    verbatim: renderers show their content as literal text.
    """
    text = " ".join(s(value).splitlines())
    parts, last = [], 0
    for start, end in code_spans(text):
        parts.append(_md_escape(text[last:start]))
        parts.append(text[start:end])
        last = end
    parts.append(_md_escape(text[last:]))
    return "".join(parts)


def md_cell(value) -> str:
    """md_text for a GFM table cell: a pipe would end the cell, so it is escaped (also inside code spans)."""
    return md_text(value).replace("|", "\\|")


def md_url(u) -> str:
    u = s(u).strip()
    return f"<{u}>" if URL_RX.match(u) else md_text(u)


def fence(code: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", code)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}\n{code}\n{ticks}"


def render_md(d: dict, L: dict) -> str:
    site = d.get("site") or {}
    lines = [f'# {md_text(L["tasks"])}: {md_text(site.get("name") or site.get("url"))}', ""]
    if site.get("url"):
        lines.append(f"- URL: {md_url(site['url'])}")
    if site.get("audit_date"):
        lines.append(f'- {md_text(L["audit_date"])}: {md_text(site["audit_date"])}')
    if site.get("cms"):
        lines.append(f'- {md_text(L["platform"])}: {md_text(site["cms"])}')
    _, readiness, _ = compute_scores(d)
    vis = compute_visibility(d)
    basis = d.get("_content_basis") if isinstance(d.get("_content_basis"), dict) else {}
    if readiness is not None:
        lines.append(f'- {md_text(L["readiness"])}: {readiness}/100')
    elif basis.get("sufficient") is False and d.get("scores"):
        lines.append(f'- {md_text(L["readiness"])}: {md_text(L["not_scored"])} ({md_text(L["content_too_thin"])})')
    if readiness is not None or vis["total"]:
        lines.append(f'- {md_text(L["visibility"])}: '
                     + (f'{vis["score"]}/100' if vis["score"] is not None else md_text(L["not_measured"])))
    lines.append("")
    tasks = [x for x in as_list(d.get("tasks")) if isinstance(x, dict)]
    for wave, lab in WAVES:
        wt = [t for t in tasks if s(t.get("wave")).lower() == wave]
        if not wt:
            continue
        lines += [f"## {md_text(L[lab])}", ""]
        for t in wt:
            lines.append(f'### {md_text(t.get("id"))} [{norm_prio(t.get("priority"))}] {md_text(t.get("title"))}')
            meta = []
            for key in ("area", "effort", "owner"):
                if t.get(key):
                    meta.append(f"**{md_text(L[key])}:** {md_text(t[key])}")
            if meta:
                lines.append(" · ".join(meta))
            lines.append("")
            st_key, st_note = task_status(t, d.get("changes"))
            if st_key:
                lines += [f'**{md_text(L["status"])}:** {md_text(L["status_" + st_key])}'
                          + (f' ({md_text(st_note)})' if st_note else ""), ""]
            if t.get("why"):
                lines += [f'**{md_text(L["why"])}:** {md_text(t["why"])}', ""]
            ev = [s(x) for x in as_list(t.get("evidence")) if s(x)]
            if ev:
                lines.append(f'**{md_text(L["evidence_repro"])}:**')
                lines += [f"- {md_text(x)}" for x in ev]
                lines.append("")
            if t.get("impact"):
                lines += [f'**{md_text(L["impact"])}:** {md_text(t["impact"])}', ""]
            steps = as_list(t.get("steps"))
            if steps:
                lines.append(f'**{md_text(L["steps"])}:**')
                lines += [f"{i}. {md_text(x)}" for i, x in enumerate(steps, 1)]
                lines.append("")
            if t.get("code"):
                lines += [f'**{md_text(L["code"])}:**', "", fence(s(t["code"])), ""]
            props = task_proposals(t)
            if props:
                lines += [f'**{md_text(L["proposals"])}:**', "",
                          f'| {md_cell(L["pages"])} | {md_cell(L["current"])} | {md_cell(L["proposed"])} | '
                          f'{md_cell(L["reason"])} |', "|---|---|---|---|"]
                lines += [f'| {md_cell(x.get("page"))} | {md_cell(x.get("current"))} | {md_cell(x.get("proposed"))} | '
                          f'{md_cell(x.get("reason"))} |' for x in props]
                lines.append("")
            acc = task_acceptance(t, L)
            if acc:
                lines.append(f'**{md_text(L["acceptance"])}:**')
                lines += [f"- [ ] {md_text(x)}" for x in acc]
                lines.append("")
            pages = as_list(t.get("pages"))
            if pages:
                lines.append(f'**{md_text(L["pages"])}:** ' + ", ".join(md_url(p) for p in pages[:20]))
                lines.append("")
    lims = as_list(d.get("limitations"))
    if lims:
        lines += [f'## {md_text(L["limitations"])}', ""] + [f"- {md_text(x)}" for x in lims] + [""]
    return "\n".join(lines).rstrip() + "\n"


# ----------------------------------------------------------------------------- CSV

def csv_cell(value) -> str:
    """Plain text that a spreadsheet will not evaluate as a formula (OWASP CSV injection)."""
    text = s(value)
    if text.lstrip(" ").startswith(CSV_FORMULA_START):
        return "'" + text
    return text


def render_csv(d: dict, L: dict) -> str:
    """tasks.csv for Google Sheets / Jira / Trello / Asana: one row per task, report columns included."""
    waves = {w: L[lab] for w, lab in WAVES}
    order = {w: i for i, (w, _) in enumerate(WAVES)}
    cols = ["ID", L["wave"], L["priority"], L["area"], L["task_title"], L["pages"], L["evidence_repro"],
            L["impact"], L["why"], L["steps"], L["acceptance"], L["effort"], L["owner"], L["status"],
            L["status_note"]]
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow([csv_cell(c) for c in cols])
    tasks = [x for x in as_list(d.get("tasks")) if isinstance(x, dict)]
    tasks.sort(key=lambda t: (order.get(s(t.get("wave")).lower(), len(WAVES)), norm_prio(t.get("priority"))))
    for t in tasks:
        wave = s(t.get("wave")).lower()
        st_key, st_note = task_status(t, d.get("changes"))
        row = [t.get("id"), waves.get(wave, wave), norm_prio(t.get("priority")), t.get("area"), t.get("title"),
               "\n".join(s(p) for p in as_list(t.get("pages"))[:20]),
               "\n".join(s(x) for x in as_list(t.get("evidence")) if s(x)),
               t.get("impact"), t.get("why"),
               "\n".join(f"{i}. {s(x)}" for i, x in enumerate(as_list(t.get("steps")), 1)),
               "\n".join(f"\u2022 {s(x)}" for x in task_acceptance(t, L)),
               t.get("effort"), t.get("owner"), L["status_" + (st_key or "open")], st_note]
        w.writerow([csv_cell(c) for c in row])
    return buf.getvalue()


def render_proposals_csv(d: dict, L: dict) -> str | None:
    """proposals.csv: one row per proposed change, with an empty column for the owner's approval."""
    rows = [(t, x) for t in as_list(d.get("tasks")) if isinstance(t, dict) for x in task_proposals(t)]
    if not rows:
        return None
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow([csv_cell(c) for c in ("ID", L["pages"], L["current"], L["proposed"], L["reason"], L["approved"])])
    for t, x in rows:
        w.writerow([csv_cell(c) for c in (t.get("id"), x.get("page"), x.get("current"), x.get("proposed"),
                                          x.get("reason"), "")])
    return buf.getvalue()


# ----------------------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(description="Render report.json to HTML + Markdown")
    ap.add_argument("data", help="Path to report.json")
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    with open(args.data, encoding="utf-8") as fh:
        d = json.load(fh)
    if not isinstance(d, dict):
        print("ERROR: report.json must contain a JSON object", file=sys.stderr)
        return 2
    # benchmark.py, compare.py, gaps.py and gsc.py write their results next to report.json
    for key, name in SIDECARS:
        path = os.path.join(os.path.dirname(os.path.abspath(args.data)), name)
        if isinstance(d.get(key), dict) or not os.path.isfile(path) or os.path.getsize(path) > MAX_SIDECAR_BYTES:
            continue
        with open(path, encoding="utf-8") as fh:
            side = json.load(fh)
        if isinstance(side, dict):
            d[key] = side
    crawl_path = os.path.join(os.path.dirname(os.path.abspath(args.data)), "crawl.json")
    if os.path.isfile(crawl_path) and os.path.getsize(crawl_path) <= MAX_CRAWL_BYTES:
        with open(crawl_path, encoding="utf-8") as fh:
            crawl = json.load(fh)
        if isinstance(crawl, dict):
            d["_content_basis"] = content_basis(crawl)  # internal: decides whether readiness is scored
    L = dict(DEFAULT_LABELS)
    for k, v in (d.get("labels") or {}).items():
        if k in L and isinstance(v, str) and v.strip():
            L[k] = v
    lang = s(d.get("language") or "en")
    lang = lang if LANG_RX.match(lang) else "en"
    if lang.split("-")[0].lower() != "en":
        given = d.get("labels") if isinstance(d.get("labels"), dict) else {}
        missing = [k for k in DEFAULT_LABELS if not (isinstance(given.get(k), str) and given[k].strip())]
        if missing:
            print(f"NOTE: {len(missing)} label(s) are missing in report.json and fall back to English: "
                  + ", ".join(missing[:8]) + (" ..." if len(missing) > 8 else ""), file=sys.stderr)

    body, title = render_html(d, L)
    with open(TEMPLATE, encoding="utf-8") as fh:
        tpl = fh.read()
    values = {"LANG": e(lang), "TITLE": e(title), "CONTENT": body}
    page = re.sub(r"\{\{(LANG|TITLE|CONTENT)\}\}", lambda m: values[m.group(1)], tpl)

    os.makedirs(args.out_dir, exist_ok=True)
    html_path = os.path.join(args.out_dir, "report.html")
    md_path = os.path.join(args.out_dir, "tz.md")
    csv_path = os.path.join(args.out_dir, "tasks.csv")
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(page)
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(render_md(d, L))
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as fh:  # BOM so Excel reads UTF-8
        fh.write(render_csv(d, L))
    proposals = render_proposals_csv(d, L)
    if proposals:
        prop_path = os.path.join(args.out_dir, "proposals.csv")
        with open(prop_path, "w", encoding="utf-8-sig", newline="") as fh:
            fh.write(proposals)
        print(f"Wrote {prop_path}")
    for warning in compute_scores(d)[2]:
        print(f"WARNING: {warning}", file=sys.stderr)
    if compute_visibility(d)["score"] is None:
        print(f"NOTE: real visibility not scored: fewer than {MIN_VISIBILITY_CHECKS} non-brand checks "
              "with a result (set query_type on geo_visibility.checks)", file=sys.stderr)
    print(f"Wrote {html_path}")
    print(f"Wrote {md_path}")
    print(f"Wrote {csv_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
