"""Active liveness: random head-movement challenge (engine + API)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.engines import active_liveness as al
from tests.conftest import PASSPORT_MRZ
from tests.test_kyc_flow import create_session, give_consent, session_headers

IMG_W = 720


def _face(nose_dx=0.0, nose_dy=0.5, width=300.0, mirror=False):
    """Synthetic YuNet row: eyes 100 px apart at y=500, mouth at y=600.
    ``nose_dx`` in inter-eye distances, ``nose_dy`` = depth between eye line
    (0) and mouth line (1)."""
    cx = 360.0
    re_x, le_x = cx - 50, cx + 50
    nose_x = cx + nose_dx * 100
    row = [cx - width / 2, 400, width, width * 1.3,
           re_x, 500, le_x, 500,
           nose_x, 500 + nose_dy * 100,
           cx - 40, 600, cx + 40, 600, 0.99]
    if mirror:
        for i in (0, 4, 6, 8, 10, 12):
            row[i] = IMG_W - row[i] - (width if i == 0 else 0)
    return row


def _pose(**kw):
    return al.pose_from_face(_face(**kw), IMG_W)


BASE = _pose()


def test_challenge_is_random_ordered_subset() -> None:
    seen = {tuple(al.new_challenge()) for _ in range(200)}
    assert all(len(c) == al.CHALLENGE_LENGTH and len(set(c)) == al.CHALLENGE_LENGTH for c in seen)
    assert all(step in al.STEPS for c in seen for step in c)
    assert len(seen) > 6  # many distinct orders, not a fixed script


def test_pose_geometry() -> None:
    assert BASE.yaw == pytest.approx(0.0)
    assert BASE.pitch == pytest.approx(0.5)
    assert _pose(nose_dx=0.3).yaw == pytest.approx(0.3)


@pytest.mark.parametrize(
    ("step", "moved"),
    [
        ("TURN", {"nose_dx": 0.35}),
        ("TURN", {"nose_dx": -0.35}),
        ("UP", {"nose_dy": 0.3}),
        ("DOWN", {"nose_dy": 0.7}),
        ("CLOSER", {"width": 380.0}),
    ],
)
def test_each_step_passes_when_performed(step, moved) -> None:
    verdict = al.evaluate([step], BASE, {0: [_pose(), _pose(**moved)]})
    assert verdict["passed"], verdict


@pytest.mark.parametrize("step", al.STEPS)
def test_each_step_fails_when_face_stays_still(step) -> None:
    verdict = al.evaluate([step], BASE, {0: [_pose(), _pose(), _pose()]})
    assert not verdict["passed"]


def test_down_threshold_is_lower_than_up() -> None:
    """Baseline is captured phone-in-hand, chin already down: little downward
    range remains, so DOWN passes on a smaller shift than UP — yet still
    requires a real movement."""
    assert al._step_threshold("DOWN") < al._step_threshold("UP")
    slight = al.pose_from_face(_face(nose_dy=0.5 + al._step_threshold("DOWN") + 0.005), IMG_W)
    assert al.evaluate(["DOWN"], BASE, {0: [slight]})["passed"]
    still = al.pose_from_face(_face(nose_dy=0.5 + al._step_threshold("DOWN") - 0.02), IMG_W)
    assert not al.evaluate(["DOWN"], BASE, {0: [still]})["passed"]


def test_steps_are_mirror_invariant() -> None:
    """Front cameras may mirror frames: no step may depend on left/right."""
    base_m = al.pose_from_face(_face(mirror=True), IMG_W)
    for step, moved in (("TURN", {"nose_dx": 0.35}), ("UP", {"nose_dy": 0.3}),
                        ("DOWN", {"nose_dy": 0.7}), ("CLOSER", {"width": 380.0})):
        mirrored = al.pose_from_face(_face(mirror=True, **moved), IMG_W)
        assert al.evaluate([step], base_m, {0: [mirrored]})["passed"], step


def test_order_matters_movements_in_the_wrong_group_fail() -> None:
    """A replay doing the right moves in the wrong order is rejected."""
    steps = ["UP", "DOWN", "TURN"]
    right = {0: [_pose(nose_dy=0.3)], 1: [_pose(nose_dy=0.7)], 2: [_pose(nose_dx=0.4)]}
    wrong = {0: [_pose(nose_dy=0.7)], 1: [_pose(nose_dx=0.4)], 2: [_pose(nose_dy=0.3)]}
    assert al.evaluate(steps, BASE, right)["passed"]
    assert not al.evaluate(steps, BASE, wrong)["passed"]


# --------------------------------------------------------------------------- #
# API (stub face provider)
# --------------------------------------------------------------------------- #
def _ready_session(client: TestClient, tenant_token: str):
    session = create_session(client, tenant_token)
    headers = session_headers(session["verification_url"])
    base = f"/v1/verification/{session['session_id']}"
    give_consent(client, headers, base)
    client.post(
        f"{base}/document",
        headers=headers,
        files={"file": ("passport.txt", PASSPORT_MRZ.encode(), "text/plain")},
        data={"document_type": "PASSPORT"},
    )
    return session, headers, base


def _challenge_upload(client, headers, base, challenge, *, final=b"selfie-final", frame=b"frame"):
    steps = challenge["steps"]
    files = [("file", ("s.jpg", b"selfie", "image/jpeg")),
             ("file_final", ("f.jpg", final, "image/jpeg"))]
    indexes = []
    for i in range(len(steps)):
        for _ in range(2):
            files.append(("frames", (f"fr{i}.jpg", frame, "image/jpeg")))
            indexes.append(str(i))
    return client.post(
        f"{base}/selfie",
        headers=headers,
        files=files,
        data={"challenge_id": challenge["challenge_id"], "frame_steps": ",".join(indexes)},
    )


def test_active_challenge_passes_liveness(client: TestClient, tenant_token: str) -> None:
    _, headers, base = _ready_session(client, tenant_token)
    challenge = client.post(f"{base}/liveness/challenge", headers=headers).json()
    assert len(challenge["steps"]) == al.CHALLENGE_LENGTH
    assert challenge["expires_in"] > 0

    response = _challenge_upload(client, headers, base, challenge)
    assert response.status_code == 202, response.text
    assert response.json()["checks"]["LIVENESS"] == "PASSED"
    assert response.json()["checks"]["FACE_MATCH"] == "PASSED"


def test_challenge_is_single_use(client: TestClient, tenant_token: str) -> None:
    _, headers, base = _ready_session(client, tenant_token)
    challenge = client.post(f"{base}/liveness/challenge", headers=headers).json()
    _challenge_upload(client, headers, base, challenge, frame=b"CHALLENGE_FAIL")
    again = _challenge_upload(client, headers, base, challenge)
    assert again.status_code == 409
    assert again.json()["detail"] == "CHALLENGE_USED"


def test_unknown_or_expired_challenge_rejected(
    client: TestClient, tenant_token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, headers, base = _ready_session(client, tenant_token)
    bogus = {"challenge_id": "nope", "steps": ["UP", "DOWN", "TURN"]}
    assert _challenge_upload(client, headers, base, bogus).json()["detail"] == "CHALLENGE_INVALID"

    challenge = client.post(f"{base}/liveness/challenge", headers=headers).json()
    import app.api.v1.verification as verification_api
    from app.db.base import utcnow as real_utcnow

    monkeypatch.setattr(verification_api, "utcnow", lambda: real_utcnow() + timedelta(hours=1))
    expired = _challenge_upload(client, headers, base, challenge)
    assert expired.status_code == 409
    assert expired.json()["detail"] == "CHALLENGE_EXPIRED"


def test_frame_steps_must_match_frames(client: TestClient, tenant_token: str) -> None:
    _, headers, base = _ready_session(client, tenant_token)
    challenge = client.post(f"{base}/liveness/challenge", headers=headers).json()
    response = client.post(
        f"{base}/selfie",
        headers=headers,
        files=[("file", ("s.jpg", b"selfie", "image/jpeg")),
               ("file_final", ("f.jpg", b"final", "image/jpeg")),
               ("frames", ("a.jpg", b"frame", "image/jpeg"))],
        data={"challenge_id": challenge["challenge_id"], "frame_steps": "7"},
    )
    assert response.status_code == 400


def test_failed_challenge_asks_for_retry(client: TestClient, tenant_token: str) -> None:
    _, headers, base = _ready_session(client, tenant_token)
    challenge = client.post(f"{base}/liveness/challenge", headers=headers).json()
    response = _challenge_upload(client, headers, base, challenge, frame=b"CHALLENGE_FAIL")
    assert response.json()["checks"]["LIVENESS"] == "RETRY"


def test_face_swapped_during_challenge_is_flagged(client: TestClient, tenant_token: str) -> None:
    _, headers, base = _ready_session(client, tenant_token)
    challenge = client.post(f"{base}/liveness/challenge", headers=headers).json()
    response = _challenge_upload(client, headers, base, challenge, final=b"FACE_CHANGED")
    state = response.json()
    assert state["checks"]["LIVENESS"] == "RETRY"
    assert state["reasons"]["LIVENESS"] == "FACE_CHANGED"
