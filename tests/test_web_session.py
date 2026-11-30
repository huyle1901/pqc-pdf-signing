import pytest

from pqc_sign.algorithms import core_algorithms
from pqc_sign.crypto_wrapper import UnifiedSigner
from pqc_sign.fixtures import make_contract_pdf, make_synthetic_pdf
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


# ---------------------------------------------------------------------- labs and scenes


def test_lab_mldsa_contract(session):
    r = session.lab_mldsa("ML-DSA-44", "hello")
    assert r["algorithm"] == "ML-DSA-44" and r["message_bytes"] == 5
    assert r["params"] == {
        "gamma1": 1 << 17,
        "gamma2": 95232,
        "beta": 78,
        "omega": 80,
        "tau": 39,
        "k": 4,
        "l": 4,
    }
    assert r["attempt_count"] == len(r["attempts"]) >= 1
    last = r["attempts"][-1]
    assert last["failed_gate"] is None and all(g["ok"] for g in last["gates"])
    assert [g["name"] for g in last["gates"]] == ["z", "r0", "ct0", "hint"]
    assert last["gates"][0]["label"] == "‖z‖∞ < γ1−β"
    for attempt in r["attempts"][:-1]:
        failing = [g["name"] for g in attempt["gates"] if not g["ok"]]
        assert failing and failing[0] == attempt["failed_gate"]
    assert r["signature_bytes"] == 2420 and r["liboqs_verified"] is True
    assert [p["part"] for p in r["layout"]] == ["c_tilde", "z", "h"]
    assert r["layout"][-1]["end"] == 2420
    assert r["hedged"] == {"differ": True, "signature_bytes": 2420}


@pytest.mark.parametrize("message", ["", "Xin chào, thế giới ✓", "a" * 1024])
def test_lab_mldsa_accepts_messages(session, message):
    r = session.lab_mldsa("ML-DSA-65", message)
    assert r["message_bytes"] == len(message.encode()) and r["liboqs_verified"]


@pytest.mark.parametrize(
    ("algorithm", "message"),
    [
        ("ML-DSA-44", "a" * 1025),
        ("ML-DSA-44", "é" * 513),
        ("ML-DSA-44", 5),
        ("SLH-DSA-SHA2-128f", "x"),
        ("RSA-2048", "x"),
        ("nope", "x"),
    ],
)
def test_lab_mldsa_rejects(session, algorithm, message):
    with pytest.raises(ValueError):
        session.lab_mldsa(algorithm, message)


def test_lab_slhdsa_contract(session):
    r = session.lab_slhdsa("SLH-DSA-SHA2-128f", "hello")
    assert r["params"] == {"n": 16, "h": 66, "d": 22, "hp": 3, "a": 6, "k": 33}
    assert isinstance(r["idx_tree"], str) and r["idx_tree"].isdigit()
    assert isinstance(r["idx_leaf"], int)
    assert len(r["layers"]) == 22 and all(layer["ok"] for layer in r["layers"])
    assert isinstance(r["layers"][0]["tree"], str)
    assert r["fors_ok"] and r["valid"] and r["flip"] is None
    assert r["signature_bytes"] == 17088 and r["sign_ms"] > 0
    parts = [p["part"] for p in r["layout"]]
    assert parts[:2] == ["R", "fors"] and parts[2:] == [f"layer{i}" for i in range(22)]


def test_lab_slhdsa_key_cached_per_algorithm(session):
    session.lab_slhdsa("SLH-DSA-SHA2-128f", "a")
    key = session._lab_keys["SLH-DSA-SHA2-128f"]
    session.lab_slhdsa("SLH-DSA-SHA2-128f", "b")
    assert session._lab_keys["SLH-DSA-SHA2-128f"] is key


def test_lab_slhdsa_flip_layer_and_fors(session):
    r = session.lab_slhdsa("SLH-DSA-SHA2-128f", "m", flip="layer:5")
    assert r["flip"]["target"] == "layer:5"
    layer5 = next(p for p in r["layout"] if p["part"] == "layer5")
    assert layer5["start"] <= r["flip"]["offset"] < layer5["end"]
    assert r["valid"] is False and r["fors_ok"] is True
    assert [layer["index"] for layer in r["layers"] if not layer["ok"]] == [5]
    r = session.lab_slhdsa("SLH-DSA-SHA2-128f", "m", flip="fors")
    fors = next(p for p in r["layout"] if p["part"] == "fors")
    assert r["flip"]["target"] == "fors"
    assert fors["start"] <= r["flip"]["offset"] < fors["end"]
    assert r["fors_ok"] is False and r["valid"] is False


@pytest.mark.parametrize("flip", ["bogus", "layer:22", "layer:-1", "layer:x", "layer:", ""])
def test_lab_slhdsa_rejects_bad_flip(session, flip):
    with pytest.raises(ValueError, match="flip"):
        session.lab_slhdsa("SLH-DSA-SHA2-128f", "m", flip=flip)


@pytest.mark.parametrize(
    ("algorithm", "message"),
    [("ML-DSA-44", "x"), ("SLH-DSA-SHA2-128f", "a" * 1025), ("SLH-DSA-SHA2-128f", 1)],
)
def test_lab_slhdsa_rejects(session, algorithm, message):
    with pytest.raises(ValueError):
        session.lab_slhdsa(algorithm, message)


def test_lab_slhdsa_trace_covers_hash_only_sets(session):
    r = session.lab_slhdsa("SLH-DSA-SHAKE-128s", "m")
    assert r["valid"] and len(r["layers"]) == 7


def test_anatomy(session):
    with pytest.raises(KeyError):
        session.anatomy("signed")
    session.create_contract()
    a = session.anatomy("original")
    assert (
        a["role"] == "original" and a["size"] == session.state()["documents"]["original"]["bytes"]
    )
    assert a["segments"][0]["start"] == 0 and a["segments"][-1]["end"] == a["size"]
    session.keygen("ML-DSA-44")
    session.sign()
    kinds = [s["kind"] for s in session.anatomy("signed")["segments"]]
    assert "signature" in kinds


def test_shadow_needs_signed_document(session):
    with pytest.raises(StepError, match="contract first"):
        session.shadow()
    session.create_contract()
    with pytest.raises(StepError, match="key first"):
        session.shadow()
    session.keygen("ML-DSA-44")
    with pytest.raises(StepError, match="Sign the contract as Alice"):
        session.shadow()


def test_shadow_flow_and_clearing(session):
    session.create_contract()
    session.keygen("ML-DSA-44")
    signed = session.sign()
    r = session.shadow()
    assert r["added_bytes"] > 0 and r["detail"]
    st = session.state()
    assert st["documents"]["shadowed"]["url"] == "/files/shadowed.pdf"
    assert st["documents"]["shadowed"]["bytes"] == signed["signed_bytes"] + r["added_bytes"]
    assert session.path_for("shadowed").exists()
    assert any(t["changed"] for t in session.document_text("shadowed")["pages"][0])
    assert session.verify("shadowed")["status"] == "MODIFIED_AFTER_SIGNING"
    session.sign()  # re-signing invalidates derived documents like tampered/forged
    assert "shadowed" not in session.state()["documents"]
    session.shadow()
    session.keygen("ML-DSA-65")
    assert "shadowed" not in session.state()["documents"]
    session.sign()
    session.shadow()
    session.create_contract()
    assert set(session.state()["documents"]) == {"original"}
    session.keygen("ML-DSA-44")
    session.sign()
    with pytest.raises(StepError, match="shadow update"):
        session.verify("shadowed")


def test_fault_with_lab_key_when_alice_not_slh(session):
    session.create_contract()
    session.keygen("ML-DSA-44")
    session.sign()
    before = session.state()["documents"]
    r = session.fault()
    assert r["caught"] is True and r["written"] is False
    assert r["algorithm"] == "SLH-DSA-SHA2-128f"
    layer = int(r["target"].removeprefix("layer:"))
    assert 0 <= layer < 22 and r["offset"] > 0
    # user-facing text is built from the structured fields; the raw exception stays in "reason"
    assert "faulty signature or mismatched key" in r["reason"]
    assert "faulty signature or mismatched key" not in r["detail"]
    assert (
        "Simulated fault: one bit" in r["detail"]
        and "before the signer's self-check" in r["detail"]
    )
    assert f"layer {layer}" in r["detail"] and "(" not in r["detail"]
    assert session.state()["documents"] == before


def test_fault_uses_alice_key_if_slh_and_needs_no_documents(session):
    session.create_contract()
    session.keygen("SLH-DSA-SHA2-128s")
    r = session.fault()
    assert r["algorithm"] == "SLH-DSA-SHA2-128s" and r["written"] is False
    assert set(session.state()["documents"]) == {"original"}


def test_fault_without_any_story_progress(session):
    r = session.fault()
    assert r["caught"] and r["algorithm"] == "SLH-DSA-SHA2-128f"


def test_fault_not_caught_is_an_error(session, monkeypatch):
    import pqc_sign.web.session as mod

    monkeypatch.setattr(mod, "sign_bytes", lambda *a, **k: b"%PDF-")
    with pytest.raises(AssertionError):
        session.fault()


def test_lab_does_not_block_story(session, monkeypatch):
    import threading

    import pqc_sign.web.session as mod

    started, release = threading.Event(), threading.Event()
    real = mod.trace_signing

    def slow(*args, **kwargs):
        started.set()
        assert release.wait(30)
        return real(*args, **kwargs)

    monkeypatch.setattr(mod, "trace_signing", slow)
    out = {}
    t = threading.Thread(target=lambda: out.update(session.lab_mldsa("ML-DSA-44", "x")))
    t.start()
    try:
        assert started.wait(30)
        assert session.state()["documents"] == {}  # would deadlock if the lab held the story lock
        session.create_contract()
    finally:
        release.set()
        t.join(30)
    assert out["attempt_count"] >= 1


def test_shadow_scene_flag_and_demo_level_error(session, tmp_path):
    assert session.state()["scenes"] == {"shadow": False}
    session.create_contract()
    session.keygen("ML-DSA-44")
    assert session.state()["scenes"] == {"shadow": False}
    session.sign()
    assert session.state()["scenes"] == {"shadow": True}
    session.create_contract()
    assert session.state()["scenes"] == {"shadow": False}
    pdf = make_synthetic_pdf(tmp_path / "u.pdf", 20_000)
    session.upload("invoice.pdf", pdf.read_bytes())
    session.keygen("ML-DSA-44")
    session.sign()
    assert session.state()["scenes"] == {"shadow": False}
    with pytest.raises(ValueError, match="needs the sample contract.*1,000,000") as e:
        session.shadow()
    assert not isinstance(e.value, StepError)
    assert "shadowed" not in session.state()["documents"]


def test_lab_message_rejects_lone_surrogate(session):
    with pytest.raises(ValueError, match="valid Unicode"):
        session.lab_mldsa("ML-DSA-44", "\ud800")


def test_lab_slhdsa_flip_digits_capped(session):
    with pytest.raises(ValueError, match="flip"):
        session.lab_slhdsa("SLH-DSA-SHA2-128f", "m", flip="layer:" + "9" * 40)


def test_fault_other_value_errors_propagate(session, monkeypatch):
    import pqc_sign.web.session as mod

    def boom(*args, **kwargs):
        raise ValueError("something else")

    monkeypatch.setattr(mod, "sign_bytes", boom)
    with pytest.raises(ValueError, match="something else"):
        session.fault()


def test_lab_slhdsa_does_not_block_story(session, monkeypatch):
    import threading

    import pqc_sign.web.session as mod

    started, release = threading.Event(), threading.Event()
    real = mod.trace_signature

    def slow(*args, **kwargs):
        started.set()
        assert release.wait(30)
        return real(*args, **kwargs)

    monkeypatch.setattr(mod, "trace_signature", slow)
    out = {}
    t = threading.Thread(target=lambda: out.update(session.lab_slhdsa("SLH-DSA-SHA2-128f", "x")))
    t.start()
    try:
        assert started.wait(30)
        assert session.state()["documents"] == {}
        session.create_contract()
    finally:
        release.set()
        t.join(30)
    assert out["valid"] is True


@pytest.mark.parametrize("lab", ["mldsa", "slhdsa"])
def test_lab_completes_while_story_lock_is_held(session, lab):
    import threading

    done = threading.Event()
    out = {}

    def run():
        if lab == "mldsa":
            out.update(session.lab_mldsa("ML-DSA-44", "x"))
        else:
            out.update(session.lab_slhdsa("SLH-DSA-SHA2-128f", "x"))
        done.set()

    with session._lock:  # a long story action is in progress
        t = threading.Thread(target=run)
        t.start()
        assert done.wait(60)
    t.join(30)
    assert out


def test_sign_never_depends_on_the_shadow_scene(session, tmp_path):
    # a page whose /Contents points at a missing object: the shadow scene cannot rewrite it,
    # but signing must still succeed and leave the story state consistent
    contract = make_contract_pdf(tmp_path / "c.pdf").read_bytes()
    broken = contract.replace(b"/Contents 4 0 R", b"/Contents 999 0 R")
    assert broken != contract
    session.upload("broken.pdf", broken)
    session.keygen("ML-DSA-44")
    r = session.sign()
    st = session.state()
    assert r["action"] == "sign" and st["last_sign"] == r and "sign" in st["steps_done"]
    assert st["scenes"] == {"shadow": False}
    with pytest.raises(ValueError, match="shadow scene needs"):
        session.shadow()


def _signed_session(session, algorithm="ML-DSA-44"):
    session.create_contract()
    session.keygen(algorithm)
    session.sign()


def test_anatomy_marks_the_tamper_offset_only_on_the_tampered_document(session):
    _signed_session(session)
    offset = session.tamper()["offset"]
    marks = session.anatomy("tampered")["marks"]
    assert [m["offset"] for m in marks] == [offset]
    assert str(offset) in marks[0]["label"] or f"{offset:,}" in marks[0]["label"]
    assert session.anatomy("signed")["marks"] == []
    assert session.anatomy("original")["marks"] == []
    session.sign()  # a new signature drops the tampered copy and its marker
    session.tamper()
    assert session.anatomy("tampered")["marks"][0]["offset"] == session.last_action["offset"]


def test_anatomy_marks_the_flipped_byte_of_an_upload(session, tmp_path):
    pdf = make_synthetic_pdf(tmp_path / "u.pdf", 20_000)
    session.upload("invoice.pdf", pdf.read_bytes())
    session.keygen("ML-DSA-44")
    session.sign()
    offset = session.tamper()["offset"]
    assert [m["offset"] for m in session.anatomy("tampered")["marks"]] == [offset]


def test_second_lab_run_is_refused_while_one_is_running(session, monkeypatch):
    import threading

    import pqc_sign.web.session as mod

    started, release = threading.Event(), threading.Event()
    real = mod.trace_signing

    def slow(*args, **kwargs):
        started.set()
        assert release.wait(30)
        return real(*args, **kwargs)

    monkeypatch.setattr(mod, "trace_signing", slow)
    t = threading.Thread(target=lambda: session.lab_mldsa("ML-DSA-44", "x"))
    t.start()
    try:
        assert started.wait(30)
        for call in (
            lambda: session.lab_mldsa("ML-DSA-44", "y"),
            lambda: session.lab_slhdsa("SLH-DSA-SHA2-128f", "y"),
            session.fault,
        ):
            with pytest.raises(StepError, match="lab run is in progress"):
                call()
    finally:
        release.set()
        t.join(30)
    assert session.lab_mldsa("ML-DSA-44", "z")["attempt_count"] >= 1  # the lock was released


def test_lab_mldsa_serves_the_expected_iterations(session):
    from pqc_sign.rejection import EXPECTED_ITERATIONS

    r = session.lab_mldsa("ML-DSA-65", "x")
    assert r["expected_iterations"] == EXPECTED_ITERATIONS["ML-DSA-65"]


def test_samples_listing(session):
    rows = session.samples()
    assert [r["id"] for r in rows] == [
        "contract",
        "invoice",
        "report",
        "signed",
        "corrupted",
        "not-a-pdf",
    ]
    assert all(set(r) == {"id", "title", "description", "kind"} for r in rows)


def test_each_sample_kind_behaves(session):
    from pypdf import PdfReader

    from pqc_sign.pdf_signer import shadow_supported

    session.load_sample("contract")
    assert session.state()["source_sample"] == "contract"
    assert session.state()["source_name"]
    session.keygen("ML-DSA-44")
    session.sign()
    assert session.state()["scenes"]["shadow"] is True
    assert shadow_supported(session.path_for("signed").read_bytes(), "1,000,000")

    session.load_sample("report")
    pages = PdfReader(session.path_for("original")).pages
    assert len(pages) >= 5 and all(len(p.extract_text()) > 200 for p in pages)

    session.load_sample("invoice")
    assert session.verify("original")["status"] == "NOT_SIGNED"

    session.load_sample("signed")
    assert session.verify("original")["status"] == "UNTRUSTED_SIGNER"
    session.keygen("ML-DSA-44")
    session.sign()
    assert session.verify("signed")["status"] == "VALID"

    with pytest.raises(ValueError) as truncated:
        session.load_sample("corrupted")
    with pytest.raises(ValueError) as upload_truncated:
        from pqc_sign.fixtures import SAMPLES

        session.upload("x.pdf", SAMPLES["corrupted"].build())
    assert str(truncated.value) == str(upload_truncated.value)
    assert "cannot be read" in str(truncated.value)

    with pytest.raises(ValueError, match="not a PDF"):
        session.load_sample("not-a-pdf")
    with pytest.raises(KeyError):
        session.load_sample("nope")


def test_load_sample_clears_derived_documents(session):
    session.create_contract()
    session.keygen("ML-DSA-44")
    session.sign()
    session.tamper()
    assert set(session.state()["documents"]) == {"original", "signed", "tampered"}
    session.load_sample("invoice")
    st = session.state()
    assert set(st["documents"]) == {"original"}
    assert st["source_sample"] == "invoice"
    session.create_contract()
    assert session.state()["source_sample"] is None
    session.load_sample("report")
    session.upload("mine.pdf", session.path_for("original").read_bytes())
    assert session.state()["source_sample"] is None


def test_failed_sample_keeps_current_document(session):
    session.load_sample("invoice")
    with pytest.raises(ValueError):
        session.load_sample("not-a-pdf")
    assert session.state()["source_sample"] == "invoice"


def test_recording_keys_survive_reset_and_restart(tmp_path):
    ws = tmp_path / "ws"
    first = DemoSession(ws, recording=True)
    assert first.state()["recording"] is True
    first.create_contract()
    a = first.keygen("ML-DSA-44")["fingerprint"]
    ca = first.state()["ca"]["fingerprint"]
    key_files = sorted((ws / "keys").glob("*.key.json"))
    assert key_files and all(f.stat().st_mode & 0o777 == 0o600 for f in key_files)
    first.reset()
    first.create_contract()
    assert first.keygen("ML-DSA-44")["fingerprint"] == a
    assert first.state()["ca"]["fingerprint"] == ca
    again = DemoSession(ws, recording=True)
    again.create_contract()
    assert again.keygen("ML-DSA-44")["fingerprint"] == a
    again.sign()
    assert again.verify("signed")["status"] == "VALID"
    assert again.keygen("ML-DSA-65")["fingerprint"] != a


def test_without_recording_keys_are_fresh(session):
    assert session.state()["recording"] is False
    session.create_contract()
    a = session.keygen("ML-DSA-44")["fingerprint"]
    session.reset()
    session.create_contract()
    assert session.keygen("ML-DSA-44")["fingerprint"] != a
    assert not (session.workdir / "keys").exists()


def _key_file(ws, name):
    return ws / "keys" / f"{name}.key.json"


def test_recording_key_dir_is_private(tmp_path):
    DemoSession(tmp_path / "ws", recording=True)
    assert (tmp_path / "ws" / "keys").stat().st_mode & 0o777 == 0o700


def test_corrupt_ca_file_is_regenerated_with_a_notice(tmp_path):
    ws = tmp_path / "ws"
    ca = DemoSession(ws, recording=True).state()["ca"]["fingerprint"]
    _key_file(ws, "ca-ML-DSA-87").write_text("{ not json")
    again = DemoSession(ws, recording=True)
    st = again.state()
    assert st["ca"]["fingerprint"] != ca
    assert "regenerated ca-ML-DSA-87" in st["recording_notice"]
    assert _key_file(ws, "ca-ML-DSA-87").stat().st_mode & 0o777 == 0o600
    assert not list((ws / "keys").glob("*.tmp*"))
    assert DemoSession(ws, recording=True).state()["ca"]["fingerprint"] == st["ca"]["fingerprint"]


def test_corrupt_alice_file_and_swapped_algorithm_are_regenerated(tmp_path):
    ws = tmp_path / "ws"
    s = DemoSession(ws, recording=True)
    s.create_contract()
    a44 = s.keygen("ML-DSA-44")["fingerprint"]
    a65 = s.keygen("ML-DSA-65")["fingerprint"]
    assert s.state()["recording_notice"] is None

    _key_file(ws, "alice-ML-DSA-44").write_bytes(b"\xff\xfe garbage")
    assert s.keygen("ML-DSA-44")["fingerprint"] != a44
    assert "alice-ML-DSA-44" in s.state()["recording_notice"]

    # an ML-DSA-65 key file copied over the ML-DSA-44 name must not be used as ML-DSA-44
    _key_file(ws, "alice-ML-DSA-44").write_bytes(_key_file(ws, "alice-ML-DSA-65").read_bytes())
    result = s.keygen("ML-DSA-44")
    assert result["algorithm"] == "ML-DSA-44" and result["fingerprint"] != a65
    s.sign()
    assert s.verify("signed")["status"] == "VALID"


def test_reset_with_a_corrupt_ca_file_stays_consistent(tmp_path):
    ws = tmp_path / "ws"
    s = DemoSession(ws, recording=True)
    s.create_contract()
    s.keygen("ML-DSA-44")
    _key_file(ws, "ca-ML-DSA-87").write_text("garbage")
    st = s.reset()
    assert st["documents"] == {} and st["alice"] is None
    assert "regenerated ca-ML-DSA-87" in st["recording_notice"]
    s.create_contract()
    s.keygen("ML-DSA-44")
    s.sign()
    assert s.verify("signed")["status"] == "VALID"


def test_previous_signer_is_repeatable_when_recording(tmp_path):
    ws = tmp_path / "ws"
    first = DemoSession(ws, recording=True)
    first.load_sample("signed")
    signer = first.verify("original")["signer_short"]
    again = DemoSession(ws, recording=True)
    again.load_sample("signed")
    assert again.verify("original")["signer_short"] == signer
    assert _key_file(ws, "previous-signer-ML-DSA-44").exists()


def test_previous_signer_without_recording_is_cached_per_process(session):
    session.load_sample("signed")
    signer = session.verify("original")["signer_short"]
    session.load_sample("signed")
    assert session.verify("original")["signer_short"] == signer


@pytest.mark.parametrize(
    ("sample", "shadow"),
    [("contract", True), ("signed", True), ("invoice", True), ("report", False)],
)
def test_shadow_scene_per_sample(session, sample, shadow):
    session.load_sample(sample)
    session.keygen("ML-DSA-44")
    session.sign()
    assert session.state()["scenes"]["shadow"] is shadow


def test_keygen_reports_generation_time_only_for_a_generated_key(tmp_path):
    s = DemoSession(tmp_path / "ws", recording=True)
    s.create_contract()
    first = s.keygen("ML-DSA-44")
    assert first["key_source"] == "generated" and first["keygen_ms"] > 0
    again = s.keygen("ML-DSA-44")  # loaded from the store: nothing was generated
    assert again["key_source"] == "stored" and again["keygen_ms"] is None
    assert again["fingerprint"] == first["fingerprint"]


def test_keygen_without_recording_is_always_generated(session):
    session.create_contract()
    for _ in range(2):
        res = session.keygen("ML-DSA-44")
        assert res["key_source"] == "generated" and res["keygen_ms"] > 0


def test_notice_names_the_reason(tmp_path):
    ws = tmp_path / "ws"
    s = DemoSession(ws, recording=True)
    s.create_contract()
    s.keygen("ML-DSA-44")
    s.keygen("ML-DSA-65")
    _key_file(ws, "alice-ML-DSA-44").write_bytes(b"\xff garbage")
    s.keygen("ML-DSA-44")
    assert "unreadable" in s.state()["recording_notice"]
    s.reset()
    assert s.state()["recording_notice"] is None  # a reset starts with a clean notice
    _key_file(ws, "alice-ML-DSA-44").write_bytes(_key_file(ws, "alice-ML-DSA-65").read_bytes())
    s.create_contract()
    s.keygen("ML-DSA-44")
    notice = s.state()["recording_notice"]
    assert "alice-ML-DSA-44" in notice and "ML-DSA-65" in notice and "unreadable" not in notice


def test_notice_collects_several_events(tmp_path):
    ws = tmp_path / "ws"
    s = DemoSession(ws, recording=True)
    s.create_contract()
    s.keygen("ML-DSA-44")
    _key_file(ws, "alice-ML-DSA-44").write_text("garbage")
    _key_file(ws, "ca-ML-DSA-87").write_text("garbage")
    s.reset()  # regenerates the CA
    s.create_contract()
    s.keygen("ML-DSA-44")  # regenerates Alice
    notice = s.state()["recording_notice"]
    assert "ca-ML-DSA-87" in notice and "alice-ML-DSA-44" in notice


def test_recording_store_tightens_an_existing_directory_and_drops_leftovers(tmp_path):
    keys = tmp_path / "ws" / "keys"
    (keys / ".tmp-abc123").mkdir(parents=True)
    (keys / ".tmp-abc123" / "half.key.json").write_text("{}")
    keys.chmod(0o755)
    DemoSession(tmp_path / "ws", recording=True)
    assert keys.stat().st_mode & 0o777 == 0o700
    assert not list(keys.glob(".tmp-*"))


def test_document_reports_whether_it_has_the_demo_amount(session, tmp_path):
    assert session.state()["document"] == {"has_demo_amount": False}
    session.create_contract()
    assert session.state()["document"] == {"has_demo_amount": True}
    pdf = make_synthetic_pdf(tmp_path / "u.pdf", 20_000)
    session.upload("invoice.pdf", pdf.read_bytes())
    assert session.state()["document"] == {"has_demo_amount": False}
    session.load_sample("invoice")
    from pqc_sign.fixtures import CONTRACT_AMOUNT
    from pqc_sign.pdf_signer import shadow_supported

    expected = shadow_supported(session.path_for("original").read_bytes(), CONTRACT_AMOUNT)
    assert session.state()["document"] == {"has_demo_amount": expected}
    session.create_contract()
    session.reset()
    assert session.state()["document"] == {"has_demo_amount": False}
