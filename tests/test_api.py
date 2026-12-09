from fastapi.testclient import TestClient

from sluis.api import COLLECTION_ID, TAXII, app

client = TestClient(app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["dry_run"] is True


def test_edl_endpoint_is_plain_text():
    r = client.get("/edl/ipv4.txt")
    assert r.headers["content-type"].startswith("text/plain")
    assert "198.51.100.23" in r.text.split()


def test_taxii_discovery_and_objects():
    d = client.get("/taxii2/")
    assert d.headers["content-type"] == TAXII
    cols = client.get("/api/v1/collections/").json()["collections"]
    assert cols[0]["id"] == COLLECTION_ID
    objs = client.get(f"/api/v1/collections/{COLLECTION_ID}/objects/").json()["objects"]
    assert any(o["type"] == "indicator" for o in objs)
    assert client.get("/api/v1/collections/nope/objects/").status_code == 404


def test_alert_to_approval_flow():
    alert = {"source": "edr", "rule": "outbound_connection", "hostname": "acct-laptop-03", "dst_ip": "198.51.100.23"}
    r = client.post("/api/alerts", json=alert).json()
    assert r["matched"] == ["edr_outbound_c2"]
    run = r["runs"][0]
    assert run["status"] == "waiting_approval"
    page = client.get("/")
    assert "Block 198.51.100.23 for the whole network." in page.text
    done = client.post(f"/api/runs/{run['id']}/decision", json={"approve": True, "actor": "it"}).json()
    assert done["status"] == "completed"
    assert client.post(f"/api/runs/{run['id']}/decision", json={"approve": True}).status_code == 409
