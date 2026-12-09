from sluis import state
from sluis.intel import exporters, feeds, pipeline, stix
from sluis.models import IndicatorType, classify

DEMO = state.DEMO


def demo():
    return {i.key: i for i in state.load_indicators(live=False)}


def test_classify():
    assert classify("198.51.100.23") is IndicatorType.IPV4
    assert classify("2001:db8::1") is IndicatorType.IPV6
    assert classify("https://x.example.com/a") is IndicatorType.URL
    assert classify("Evil.Example.NET") is IndicatorType.DOMAIN
    assert classify("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") is IndicatorType.SHA256
    assert classify("not an indicator") is None


def test_urlhaus_skips_offline_and_comments():
    urls = [v for v, _ in feeds.parse_urlhaus_csv((DEMO / "urlhaus_sample.csv").read_text())]
    assert "http://old-campaign.example.org/doc.zip" not in urls
    assert len(urls) == 3


def test_threatfox_strips_port():
    values = [v for v, _ in feeds.parse_threatfox_json((DEMO / "threatfox_sample.json").read_text())]
    assert "198.51.100.23" in values


def test_corroboration_raises_confidence():
    inds = demo()
    c2 = inds[("ipv4", "198.51.100.23")]  # threatfox + feodotracker
    assert c2.sources == ["feodotracker", "threatfox"]
    single = inds[("ipv4", "192.0.2.77")]  # feodotracker only
    assert c2.confidence > single.confidence


def test_internal_and_allowlisted_values_never_score():
    inds = demo()
    assert inds[("ipv4", "10.20.30.40")].allowlisted  # private range reported by a feed
    assert inds[("ipv4", "10.20.30.40")].confidence == 0


def test_allowlist_domain_matches_subdomains_and_urls():
    raw = [("https://login-update.example.com/m365/", feeds.Sighting("urlhaus", state.DEMO_NOW))]
    [ind] = pipeline.build(raw, ["example.com"], now=state.DEMO_NOW)
    assert ind.allowlisted


def test_decay():
    from datetime import timedelta

    raw = [("203.0.113.9", feeds.Sighting("feodotracker", state.DEMO_NOW - timedelta(days=30)))]
    [old] = pipeline.build(raw, now=state.DEMO_NOW)
    assert old.confidence == 85 - 50


def test_stix_bundle_is_deterministic_and_linked():
    inds = list(demo().values())
    a, b = stix.bundle(inds, now=state.DEMO_NOW), stix.bundle(inds, now=state.DEMO_NOW)
    ids_a = sorted(o["id"] for o in a["objects"])
    assert ids_a == sorted(o["id"] for o in b["objects"])
    types = {o["type"] for o in a["objects"]}
    assert {"identity", "indicator", "malware", "relationship"} <= types
    patterns = [o["pattern"] for o in a["objects"] if o["type"] == "indicator"]
    assert "[ipv4-addr:value = '198.51.100.23']" in patterns
    assert not any("10.20.30.40" in p for p in patterns)
    for rel in (o for o in a["objects"] if o["type"] == "relationship"):
        assert rel["source_ref"].startswith("indicator--") and rel["target_ref"].startswith("malware--")


def test_stix_pattern_escaping():
    from sluis.models import Indicator

    ind = Indicator(IndicatorType.URL, "http://x.example.net/a'b\\c")
    assert stix.pattern(ind) == "[url:value = 'http://x.example.net/a\\'b\\\\c']"


def test_edl_respects_confidence_and_type():
    inds = list(demo().values())
    out = exporters.edl(inds, {IndicatorType.IPV4}, min_confidence=60).split()
    assert "198.51.100.23" in out and "10.20.30.40" not in out
    urls = exporters.edl(inds, {IndicatorType.URL}, min_confidence=0).split()
    assert all("://" not in u for u in urls)
