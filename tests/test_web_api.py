import os
import re

import pytest
from fastapi.testclient import TestClient

from pqc_sign.fixtures import make_synthetic_pdf
from pqc_sign.web.app import create_app

# any http(s) URL except the SVG XML namespace identifier (not a network request)
EXTERNAL = re.compile(r"https?://(?!www\.w3\.org/2000/svg)")


@pytest.fixture()
def client(tmp_path):
    return TestClient(create_app(tmp_path / "ws"))


def test_story_over_http(client):
    assert client.post("/api/contract").status_code == 200
    r = client.post("/api/keygen", json={"algorithm": "ML-DSA-44"})
    assert r.status_code == 200 and r.json()["algorithm"] == "ML-DSA-44"
    assert client.post("/api/sign", json={"encoding": "base64"}).json()["signature_bytes"] == 2420
    assert client.post("/api/verify", json={"document": "signed"}).json()["status"] == "VALID"
    assert client.post("/api/tamper").status_code == 200
    v = client.post("/api/verify", json={"document": "tampered"}).json()
    assert v["status"] == "INVALID_SIGNATURE"
    assert client.post("/api/forge").status_code == 200
    v = client.post("/api/verify", json={"document": "forged"}).json()
    assert v["status"] == "UNTRUSTED_SIGNER"
    st = client.get("/api/state").json()
    assert set(st["documents"]) == {"original", "signed", "tampered", "forged"}
    pdf = client.get(st["documents"]["tampered"]["url"])
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.headers["cache-control"] == "no-store"
    assert b"9,000,000" in pdf.content


def test_out_of_order_409(client):
    r = client.post("/api/sign", json={})
    assert r.status_code == 409 and "step 1" in r.json()["error"]
    client.post("/api/contract")
    r = client.post("/api/verify", json={"document": "signed"})
    assert r.status_code == 409 and "step 2" in r.json()["error"]


def test_bad_input_400(client):
    client.post("/api/contract")
    assert client.post("/api/keygen", json={"algorithm": "DSA-512"}).status_code == 400
    assert client.post("/api/verify", json={"document": "../x"}).status_code == 400
    client.post("/api/keygen", json={"algorithm": "ML-DSA-44"})
    assert client.post("/api/sign", json={"encoding": "hex"}).status_code == 400


def test_files_whitelist_and_traversal_404(client):
    client.post("/api/contract")
    assert client.get("/files/original.pdf").status_code == 200
    for bad in ("/files/signed.pdf", "/files/alice.pdf", "/files/..%2F..%2Fetc%2Fpasswd"):
        assert client.get(bad).status_code == 404, bad


def test_upload_pdf_and_reject_non_pdf(client, tmp_path):
    pdf = make_synthetic_pdf(tmp_path / "u.pdf", 10_000).read_bytes()
    r = client.post("/api/upload", files={"file": ("invoice.pdf", pdf, "application/pdf")})
    assert r.status_code == 200 and client.get("/api/state").json()["source_name"] == "invoice.pdf"
    r = client.post("/api/upload", files={"file": ("x.pdf", b"hello", "application/pdf")})
    assert r.status_code == 400 and "PDF" in r.json()["error"]


def test_upload_too_large_413(client, monkeypatch):
    import pqc_sign.web.session as mod

    monkeypatch.setattr(mod, "MAX_UPLOAD_BYTES", 100)
    r = client.post("/api/upload", files={"file": ("x.pdf", b"%PDF-" + b"x" * 200, "x")})
    assert r.status_code == 413


def test_reset(client):
    client.post("/api/contract")
    assert client.post("/api/reset").json()["documents"] == {}


def test_compare(client):
    client.post("/api/contract")
    rows = client.post("/api/compare").json()["rows"]
    assert len(rows) == 16 and all(r["status"] == "VALID" for r in rows)


def test_algorithms_endpoint_reports_ecdsa_upper_bound(client):
    rows = {r["name"]: r for r in client.get("/api/algorithms").json()["algorithms"]}
    assert rows["ECDSA-P256"]["sig_bytes"] == 72 and rows["ECDSA-P384"]["sig_bytes"] == 104


def test_algorithms_endpoint_serves_the_family_palette(client):
    from pqc_sign.algorithms import FAMILY_COLORS

    families = client.get("/api/algorithms").json()["families"]
    assert families == FAMILY_COLORS and families is not FAMILY_COLORS


def test_algorithms_endpoint_17_rows(client):
    rows = client.get("/api/algorithms").json()["algorithms"]
    assert len(rows) == 17
    mldsa = next(r for r in rows if r["name"] == "ML-DSA-65")
    assert mldsa == {
        "name": "ML-DSA-65",
        "family": "ml-dsa",
        "nist_level": 3,
        "core": True,
        "pk_bytes": 1952,
        "sig_bytes": 3309,
        "sig_is_upper_bound": False,
        "hypertree_layers": None,
    }
    layers = {r["name"]: r["hypertree_layers"] for r in rows if r["hypertree_layers"]}
    assert layers["SLH-DSA-SHA2-128f"] == 22 and layers["SLH-DSA-SHA2-256s"] == 8
    assert "HashSLH-DSA-SHA2-128f" not in layers


def test_index_and_assets_have_no_external_urls(client):
    index = client.get("/")
    assert index.status_code == 200 and "PQC Notary" in index.text
    assets = re.findall(r'(?:href|src)="(/static/[^"]+)"', index.text)
    assert "/static/app.js" in assets and "/static/styles.css" in assets
    for path in assets:
        body = client.get(path)
        assert body.status_code == 200, path
        assert not EXTERNAL.search(body.text), path
    assert not EXTERNAL.search(index.text)


def test_text_endpoint(client):
    client.post("/api/contract")
    r = client.get("/api/text/original")
    assert r.status_code == 200 and r.json()["pages"]
    assert client.get("/api/text/signed").status_code == 404


def _encrypted_pdf() -> bytes:
    import io

    from pypdf import PdfWriter

    w = PdfWriter()
    w.add_blank_page(100, 100)
    w.encrypt("secret")
    buf = io.BytesIO()
    w.write(buf)
    return buf.getvalue()


@pytest.mark.parametrize(
    ("content", "message"),
    [(b"%PDF-1.4\njunk", "cannot be read"), (_encrypted_pdf(), "encrypted")],
)
def test_upload_unusable_pdf_rejected_400(client, content, message):
    r = client.post("/api/upload", files={"file": ("x.pdf", content, "application/pdf")})
    assert r.status_code == 400 and message in r.json()["error"]
    assert client.get("/api/state").json()["documents"] == {}


def test_cross_origin_post_rejected(client):
    r = client.post("/api/reset", headers={"Origin": "http://evil.example"})
    assert r.status_code == 403
    assert client.post("/api/reset", headers={"Origin": "http://testserver"}).status_code == 200
    assert client.post("/api/reset").status_code == 200  # no Origin header (curl, tests)


def test_declared_oversize_body_rejected_early(client, monkeypatch):
    import pqc_sign.web.session as mod

    monkeypatch.setattr(mod, "MAX_UPLOAD_BYTES", 1000)
    r = client.post(
        "/api/upload",
        content=b"x" * 10,
        headers={"Content-Length": str(10**9), "Content-Type": "multipart/form-data; boundary=x"},
    )
    assert r.status_code == 413


def test_algorithm_picker_offers_all_17(client):
    index = client.get("/static/app.js").text
    assert "if (!a.core) continue;" not in index


def test_static_assets_are_revalidated_so_updates_show_immediately(client):
    for path in ("/static/app.js", "/static/styles.css", "/"):
        r = client.get(path)
        assert r.status_code == 200
        assert r.headers["cache-control"] in ("no-cache", "no-store"), path


def test_pypdf_errors_become_400_json(client, monkeypatch):
    from pypdf.errors import PdfReadError

    def broken(*args, **kwargs):
        raise PdfReadError("EOF marker not found")

    client.post("/api/contract")
    client.post("/api/keygen", json={"algorithm": "ML-DSA-44"})
    monkeypatch.setattr(client.app.state.session, "sign", broken)
    r = client.post("/api/sign", json={})
    assert r.status_code == 400
    assert r.json() == {"error": "this PDF cannot be processed (EOF marker not found)"}


def test_lab_mldsa_api(client):
    r = client.post("/api/lab/mldsa", json={"algorithm": "ML-DSA-44", "message": "Xin chào ✓"})
    assert r.status_code == 200
    body = r.json()
    assert body["message_bytes"] == len("Xin chào ✓".encode()) and body["liboqs_verified"]
    assert body["attempts"] and body["layout"][0]["part"] == "c_tilde"


def test_lab_mldsa_api_errors(client):
    bad = {"algorithm": "DSA-512", "message": "x"}
    assert client.post("/api/lab/mldsa", json=bad).status_code == 400
    big = {"algorithm": "ML-DSA-44", "message": "a" * 1025}
    r = client.post("/api/lab/mldsa", json=big)
    assert r.status_code == 400 and "1024" in r.json()["error"]
    assert client.post("/api/lab/mldsa", json={"algorithm": "ML-DSA-44"}).status_code == 400
    r = client.post("/api/lab/mldsa", json=big, headers={"Origin": "http://evil.example"})
    assert r.status_code == 403


def test_lab_slhdsa_api(client):
    r = client.post(
        "/api/lab/slhdsa",
        json={"algorithm": "SLH-DSA-SHA2-128f", "message": "hi", "flip": "layer:3"},
    )
    assert r.status_code == 200
    body = r.json()
    assert isinstance(body["idx_tree"], str) and body["flip"]["target"] == "layer:3"
    assert body["valid"] is False
    r = client.post("/api/lab/slhdsa", json={"algorithm": "SLH-DSA-SHA2-128f", "message": "hi"})
    assert r.json()["flip"] is None


def test_lab_slhdsa_api_errors(client):
    ok = {"algorithm": "SLH-DSA-SHA2-128f", "message": "hi"}
    assert client.post("/api/lab/slhdsa", json={**ok, "flip": "layer:99"}).status_code == 400
    assert client.post("/api/lab/slhdsa", json={**ok, "flip": "nope"}).status_code == 400
    assert client.post("/api/lab/slhdsa", json={**ok, "algorithm": "ML-DSA-44"}).status_code == 400


def test_anatomy_api(client):
    assert client.get("/api/anatomy/original").status_code == 404
    assert client.get("/api/anatomy/..%2Fx").status_code == 404
    client.post("/api/contract")
    r = client.get("/api/anatomy/original")
    assert r.status_code == 200 and r.json()["segments"]


def test_anatomy_marks_over_http(client):
    client.post("/api/contract")
    client.post("/api/keygen", json={"algorithm": "ML-DSA-44"})
    client.post("/api/sign", json={})
    offset = client.post("/api/tamper").json()["offset"]
    assert client.get("/api/anatomy/signed").json()["marks"] == []
    assert [m["offset"] for m in client.get("/api/anatomy/tampered").json()["marks"]] == [offset]


def test_shadow_flow_over_http(client):
    assert client.post("/api/shadow").status_code == 409
    client.post("/api/contract")
    client.post("/api/keygen", json={"algorithm": "ML-DSA-44"})
    r = client.post("/api/shadow")
    assert r.status_code == 409 and "Sign the contract as Alice" in r.json()["error"]
    client.post("/api/sign", json={})
    assert client.post("/api/shadow").json()["added_bytes"] > 0
    v = client.post("/api/verify", json={"document": "shadowed"}).json()
    assert v["status"] == "MODIFIED_AFTER_SIGNING"
    assert client.get("/files/shadowed.pdf").status_code == 200
    assert client.get("/api/text/shadowed").status_code == 200
    kinds = {s["kind"] for s in client.get("/api/anatomy/shadowed").json()["segments"]}
    assert "appended" in kinds


def test_fault_over_http(client):
    client.post("/api/contract")
    client.post("/api/keygen", json={"algorithm": "ML-DSA-44"})
    client.post("/api/sign", json={})
    before = client.get("/api/state").json()["documents"]
    r = client.post("/api/fault")
    assert r.status_code == 200
    body = r.json()
    assert body["caught"] is True and body["written"] is False
    assert client.get("/api/state").json()["documents"] == before


def test_json_routes_reject_oversized_bodies_413(client):
    huge = {"algorithm": "ML-DSA-44", "message": "a" * (64 * 1024 + 1)}
    for path in ("/api/lab/mldsa", "/api/lab/slhdsa", "/api/keygen", "/api/verify"):
        r = client.post(path, json=huge)
        assert r.status_code == 413 and "64 KiB" in r.json()["error"], path
    r = client.post(
        "/api/lab/mldsa",
        content=b"{}",
        headers={"Content-Length": str(10**9), "Content-Type": "application/json"},
    )
    assert r.status_code == 413


def test_undeclared_chunked_bodies_are_counted_and_replayed(client):
    def chunks(total):
        for _ in range(total // 1024):
            yield b" " * 1024

    r = client.post(
        "/api/lab/mldsa", content=chunks(80 * 1024), headers={"Content-Type": "application/json"}
    )
    assert r.status_code == 413

    def small():
        yield b'{"algorithm": "ML-DSA-44",'
        yield b' "message": "hi"}'

    r = client.post("/api/lab/mldsa", content=small(), headers={"Content-Type": "application/json"})
    assert r.status_code == 200 and r.json()["message_bytes"] == 2


def test_state_reports_shadow_scene(client):
    assert client.get("/api/state").json()["scenes"] == {"shadow": False}


def test_chunked_oversize_upload_refused_413(client, monkeypatch):
    import pqc_sign.web.session as mod

    monkeypatch.setattr(mod, "MAX_UPLOAD_BYTES", 1000)

    def body():
        for _ in range(100):
            yield b"x" * 1024

    r = client.post(
        "/api/upload", content=body(), headers={"Content-Type": "multipart/form-data; boundary=x"}
    )
    assert r.status_code == 413 and "too large" in r.json()["error"]


def test_normal_upload_still_works_after_limit_change(client, tmp_path):
    pdf = make_synthetic_pdf(tmp_path / "n.pdf", 200_000).read_bytes()
    r = client.post("/api/upload", files={"file": ("n.pdf", pdf, "application/pdf")})
    assert r.status_code == 200


@pytest.mark.parametrize(
    ("path", "body", "field"),
    [
        ("/api/keygen", {}, "algorithm"),
        ("/api/keygen", {"algorithm": 5}, "algorithm"),
        ("/api/verify", {"document": None}, "document"),
        ("/api/lab/slhdsa", {"algorithm": "SLH-DSA-SHA2-128f"}, "message"),
    ],
)
def test_invalid_body_uses_the_error_shape(client, path, body, field):
    r = client.post(path, json=body)
    assert r.status_code == 400
    assert list(r.json()) == ["error"] and r.json()["error"].startswith(f"{field}: ")


def test_malformed_json_uses_the_error_shape(client):
    r = client.post(
        "/api/keygen", content=b"{not json", headers={"content-type": "application/json"}
    )
    assert r.status_code == 400 and list(r.json()) == ["error"]


def test_samples_routes(client):
    rows = client.get("/api/samples").json()["samples"]
    assert [r["id"] for r in rows][0] == "contract" and len(rows) == 6
    r = client.post("/api/sample/invoice")
    assert r.status_code == 200
    assert client.get("/api/state").json()["source_sample"] == "invoice"
    assert client.post("/api/sample/nope").status_code == 404
    r = client.post("/api/sample/not-a-pdf")
    assert r.status_code == 400 and "not a PDF" in r.json()["error"]


def test_no_secret_key_in_any_response(tmp_path):
    import base64

    from pqc_sign.crypto_wrapper import load_keypair

    ws = tmp_path / "ws"
    client = TestClient(create_app(ws, recording=True))
    bodies = [client.post("/api/sample/signed").content]  # also stores the previous signer
    bodies.append(client.post("/api/sample/contract").content)
    bodies.append(client.post("/api/keygen", json={"algorithm": "ML-DSA-44"}).content)
    bodies.append(client.post("/api/sign", json={"encoding": "base64"}).content)
    bodies.append(client.post("/api/verify", json={"document": "signed"}).content)
    bodies.append(client.post("/api/tamper").content)
    bodies.append(client.post("/api/forge").content)
    bodies.append(client.post("/api/shadow").content)
    bodies.append(client.post("/api/fault").content)
    bodies.append(client.post("/api/compare").content)
    lab = {"algorithm": "ML-DSA-44", "message": "hello"}
    bodies.append(client.post("/api/lab/mldsa", json=lab).content)
    bodies.append(
        client.post("/api/lab/slhdsa", json={**lab, "algorithm": "SLH-DSA-SHA2-128f"}).content
    )
    state = client.get("/api/state")
    bodies += [state.content, client.get("/api/samples").content]
    bodies.append(client.get("/api/algorithms").content)
    for role in state.json()["documents"]:
        bodies.append(client.get(f"/api/text/{role}").content)
        bodies.append(client.get(f"/api/anatomy/{role}").content)
        bodies.append(client.get(f"/files/{role}.pdf").content)
    assert len(bodies) > 20 and all(bodies)
    secrets = [load_keypair(p).secret_key for p in (ws / "keys").glob("*.key.json")]
    assert len(secrets) == 3  # CA, previous signer, Alice
    for secret in secrets:
        needles = [secret, base64.b64encode(secret), secret.hex().encode()]
        needles += [base64.b64encode(secret[:48]), secret[:48]]
        for body in bodies:
            assert not any(n in body for n in needles)


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_unwritable_key_store_is_a_json_error(tmp_path):
    ws = tmp_path / "ws"
    client = TestClient(create_app(ws, recording=True))
    client.post("/api/contract")
    (ws / "keys").chmod(0o500)
    try:
        r = client.post("/api/keygen", json={"algorithm": "ML-DSA-44"})
    finally:
        (ws / "keys").chmod(0o700)
    assert r.status_code == 500
    assert r.headers["content-type"].startswith("application/json")
    assert "error" in r.json()


def test_recording_badge_is_not_part_of_the_page_title(tmp_path):
    html = TestClient(create_app(tmp_path / "ws")).get("/").text
    assert "<h1>PQC Notary</h1>" in html
    assert html.index('id="recording-badge"') > html.index("</h1>")


def test_a_key_error_inside_a_sample_load_is_not_reported_as_unknown_sample(client, monkeypatch):
    def broken(_sample_id):
        raise KeyError("internal bug")

    monkeypatch.setattr(client.app.state.session, "load_sample", broken)
    assert client.post("/api/sample/contract").status_code == 400  # not the 404 of an unknown id
    assert client.post("/api/sample/nope").status_code == 404


def test_results_routes(tmp_path):
    from _results_fixtures import make_run

    results = tmp_path / "results"
    make_run(results, "r1")
    c = TestClient(create_app(tmp_path / "ws", results_dir=results))
    runs = c.get("/api/results/runs").json()["runs"]
    assert [r["run_id"] for r in runs] == ["r1"]
    data = c.get("/api/results").json()
    assert data["run"]["run_id"] == "r1" and data["size_speed"]
    assert c.get("/api/results", params={"run": "r1"}).status_code == 200
    for bad in ("nope", "../r1", ".."):
        r = c.get("/api/results", params={"run": bad})
        assert r.status_code == 404 and "error" in r.json()
    empty = TestClient(create_app(tmp_path / "ws2", results_dir=tmp_path / "none"))
    assert empty.get("/api/results/runs").json() == {"runs": []}
    assert empty.get("/api/results").status_code == 404


def test_results_default_dir_is_repo_results(tmp_path):
    from pathlib import Path

    from pqc_sign.web import app as app_mod

    assert app_mod.DEFAULT_RESULTS_DIR == Path(app_mod.__file__).resolve().parents[3] / "results"
    assert (app_mod.DEFAULT_RESULTS_DIR / "sample").is_dir()


def test_results_error_statuses(tmp_path, monkeypatch):
    from _results_fixtures import make_run

    results = tmp_path / "results"
    d = make_run(results, "r1")
    (d / "exp3_pdf_bloat.csv").write_text("bad\n1\n")
    c = TestClient(create_app(tmp_path / "ws", results_dir=results))
    r = c.get("/api/results", params={"run": "r1"})
    assert r.status_code == 422 and "exp3_pdf_bloat.csv" in r.json()["error"]
    assert c.get("/api/results", params={"run": "zzz"}).status_code == 404

    from pqc_sign import results_view

    def bug(*_):
        raise KeyError("bug")

    monkeypatch.setattr(results_view, "load_run", bug)
    assert c.get("/api/results").status_code != 404


def test_results_dir_env_override(tmp_path, monkeypatch):
    from _results_fixtures import make_run

    make_run(tmp_path / "res", "envrun")
    monkeypatch.setenv("PQC_RESULTS_DIR", str(tmp_path / "res"))
    c = TestClient(create_app(tmp_path / "ws"))
    assert [r["run_id"] for r in c.get("/api/results/runs").json()["runs"]] == ["envrun"]


def test_state_reports_demo_amount_capability_over_http(client, tmp_path):
    client.post("/api/contract")
    assert client.get("/api/state").json()["document"] == {"has_demo_amount": True}
    pdf = make_synthetic_pdf(tmp_path / "u.pdf", 10_000).read_bytes()
    client.post("/api/upload", files={"file": ("invoice.pdf", pdf, "application/pdf")})
    assert client.get("/api/state").json()["document"] == {"has_demo_amount": False}
