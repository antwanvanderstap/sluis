from sluis import correlate, state

D = state.DEMO


def test_exposure_ranks_critical_ransomware_first_and_dedupes():
    kev = correlate.load_kev((D / "kev_sample.json").read_text())
    assets = correlate.load_assets((D / "assets.csv").read_text())
    ex = correlate.exposure((D / "scan_findings.csv").read_text(), assets, kev)
    assert [(e.asset.hostname, e.cve) for e in ex] == [
        ("fs01", "CVE-2023-27997"),  # high criticality + ransomware
        ("fw01", "CVE-2024-3400"),  # high criticality
        ("acct-laptop-03", "CVE-2023-36884"),
    ]  # reception-pc's CVE is not in KEV, and the duplicate fs01 row is dropped
    assert "ransomware" in ex[0].summary()


def test_sightings_match_events_to_indicators():
    inds = state.load_indicators(live=False)
    hits = correlate.sightings(state.demo_alerts(), inds)
    assert {(m.field, m.indicator.value) for m in hits} == {
        ("src_ip", "198.51.100.23"),
        ("dst_ip", "198.51.100.23"),
    }
