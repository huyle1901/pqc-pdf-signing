import pytest

from pqc_sign.algorithms import core_algorithms
from pqc_sign.crypto_wrapper import UnifiedSigner
from pqc_sign.fixtures import make_synthetic_pdf
from pqc_sign.web.session import DemoSession, StepError


@pytest.fixture()
def session(tmp_path):
    return DemoSession(tmp_path / "ws")


def test_full_story_statuses(session):
    session.create_contract()
    session.keygen("ML-DSA-65")
    signed = session.sign()
    assert signed["algorithm"] == "ML-DSA-65"
    assert signed["signature_bytes"] == 3309
    assert signed["added_bytes"] == signed["signed_bytes"] - signed["original_bytes"]
    assert signed["sign_ms"] > 0
    assert signed["certificate_bytes"] > 4627  # holds the CA's ML-DSA-87 signature

    v = session.verify("signed")
    assert v["status"] == "VALID" and v["label"] == "VALID"
    assert v["signer_name"] == "Alice"  # certified by the notary CA that Bob trusts
    assert v["checks"] == {"content_intact": True, "no_extra_data": True, "signer_trusted": True}
    assert v["nist_level"] == 3 and v["digest_alg"] == "sha384"

    t = session.tamper()
    assert "9,000,000" in t["detail"]
    v = session.verify("tampered")
    assert v["status"] == "INVALID_SIGNATURE" and v["checks"]["content_intact"] is False

    session.forge()
    v = session.verify("forged")
    assert v["status"] == "UNTRUSTED_SIGNER" and v["label"] == "UNTRUSTED SIGNER"
    assert v["signer_name"] is None and v["checks"]["signer_trusted"] is False

    st = session.state()
    assert set(st["documents"]) == {"original", "signed", "tampered", "forged"}
    assert st["mallory"]["algorithm"] == "ML-DSA-65"
    assert st["last_verify"]["document"] == "forged"
    assert st["last_sign"]["algorithm"] == "ML-DSA-65"


def test_verify_original_is_not_signed(session):
    session.create_contract()
    session.keygen("ECDSA-P256")
    assert session.verify("original")["status"] == "NOT_SIGNED"


@pytest.mark.parametrize(
    ("action", "missing"),
    [
        (lambda s: s.keygen("ML-DSA-44"), "contract"),
        (lambda s: s.sign(), "contract"),
        (lambda s: s.verify("signed"), "contract"),
        (lambda s: s.tamper(), "contract"),
        (lambda s: s.forge(), "contract"),
    ],
)
def test_out_of_order_before_contract(session, action, missing):
    with pytest.raises(StepError, match=missing):
        action(session)


def test_out_of_order_after_contract(session):
    session.create_contract()
    with pytest.raises(StepError, match="key"):
        session.sign()
    session.keygen("ML-DSA-44")
    for action in (lambda: session.verify("signed"), session.tamper, session.forge):
        with pytest.raises(StepError, match="Sign"):
            action()
    session.sign()
    with pytest.raises(StepError, match="Change the amount"):
        session.verify("tampered")


def test_algorithm_change_clears_documents(session):
    session.create_contract()
    session.keygen("ML-DSA-65")
    session.sign()
    session.tamper()
    session.keygen("SLH-DSA-SHA2-128s")
    st = session.state()
    assert set(st["documents"]) == {"original"}
    assert st["algorithm"] == "SLH-DSA-SHA2-128s"
    assert st["last_verify"] is None
    assert st["last_sign"] is None
    session.sign()
    assert session.verify("signed")["algorithm"] == "SLH-DSA-SHA2-128s"


def test_upload_without_amount_flips_byte(session, tmp_path):
    pdf = make_synthetic_pdf(tmp_path / "u.pdf", 20_000)
    session.upload("invoice.pdf", pdf.read_bytes())
    session.keygen("ML-DSA-44")
    session.sign()
    t = session.tamper()
    assert "byte" in t["detail"]
    assert session.verify("tampered")["status"] == "INVALID_SIGNATURE"
    assert session.state()["source_name"] == "invoice.pdf"


def test_upload_without_amount_forge_flips_byte_and_resigns_with_new_key(session, tmp_path):
    pdf = make_synthetic_pdf(tmp_path / "u.pdf", 20_000)
    session.upload("invoice.pdf", pdf.read_bytes())
    session.keygen("ML-DSA-44")
    session.sign()
    action = session.forge()
    assert action["action"] == "forge" and "changed one byte" in action["detail"]
    assert action["algorithm"] == "ML-DSA-44"
    assert session.mallory is not None
    assert session.mallory.public_key != session.alice.public_key
    assert session.verify("forged")["status"] == "UNTRUSTED_SIGNER"
    assert not (session.workdir / "_content.pdf").exists()  # scratch file cleaned up


def test_upload_rejects_non_pdf(session):
    with pytest.raises(ValueError, match="PDF"):
        session.upload("x.pdf", b"not a pdf")


def test_upload_rejects_oversize(session, monkeypatch):
    import pqc_sign.web.session as mod

    monkeypatch.setattr(mod, "MAX_UPLOAD_BYTES", 10)
    with pytest.raises(ValueError, match="too large"):
        session.upload("x.pdf", b"%PDF-1.7 " + b"x" * 100)


def test_compare_rows_cover_core_algorithms(session):
    session.create_contract()
    rows = session.compare()
    assert [r["algorithm"] for r in rows] == [a.name for a in core_algorithms()]
    assert all(r["status"] == "VALID" for r in rows)
    sizes = {r["algorithm"]: r["sig_bytes"] for r in rows}
    with UnifiedSigner("SLH-DSA-SHA2-256f") as s:
        assert sizes["SLH-DSA-SHA2-256f"] == s.sizes()["sig_bytes"]
    assert all(r["signed_bytes"] > r["original_bytes"] for r in rows)


def test_reset_clears_workspace(session):
    session.create_contract()
    session.keygen("ML-DSA-44")
    session.sign()
    session.reset()
    st = session.state()
    assert st["documents"] == {} and st["alice"] is None and st["steps_done"] == []


def test_path_for_unknown_role(session):
    session.create_contract()
    assert session.path_for("original").exists()
    for role in ("signed", "../etc/passwd", "alice.key"):
        with pytest.raises(KeyError):
            session.path_for(role)


def _changed_words(doc):
    return [t["t"] for page in doc["pages"] for t in page if t["changed"]]


def test_document_text_highlights_tampered_amount(session):
    session.create_contract()
    session.keygen("ML-DSA-44")
    session.sign()
    session.tamper()
    original = session.document_text("original")
    assert "1,000,000" in "".join(t["t"] for t in original["pages"][0])
    assert _changed_words(original) == []
    assert _changed_words(session.document_text("signed")) == []
    assert _changed_words(session.document_text("tampered")) == ["9,000,000"]
    session.forge()
    assert _changed_words(session.document_text("forged")) == ["9,000,000"]


def test_document_text_unknown_role(session):
    session.create_contract()
    with pytest.raises(KeyError):
        session.document_text("tampered")


def test_concurrent_actions_never_crash(session):
    import threading

    session.create_contract()
    session.keygen("ML-DSA-44")
    session.sign()
    errors = []

    def worker(i):
        try:
            for _ in range(5):
                (session.verify if i % 2 else lambda _d: session.sign())("signed")
                session.state()
        except StepError:
            pass
        except Exception as e:  # noqa: BLE001
            errors.append(repr(e))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


def test_state_exposes_notary_ca_and_alice_certificate(session):
    st = session.state()
    assert st["ca"]["algorithm"] == "ML-DSA-87" and st["ca"]["name"] == "Notary CA"
    session.create_contract()
    session.keygen("SLH-DSA-SHA2-128f")
    st = session.state()
    assert st["alice"]["certified_by"] == st["ca"]["short"]
    assert st["trusted"] == [st["ca"]["short"]]


def test_compare_reports_median_of_several_runs(session):
    session.create_contract()
    rows = session.compare()
    assert all(r["runs"] == 3 for r in rows)


def test_page_texts_of_unreadable_file_is_empty(tmp_path):
    bad = tmp_path / "bad.pdf"
    bad.write_bytes(b"%PDF-1.4 garbage")
    assert DemoSession._page_texts(bad) == []
    assert DemoSession._page_texts(tmp_path / "missing.pdf") == []
