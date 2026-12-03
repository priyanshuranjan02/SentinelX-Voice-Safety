from src.api.routes.health import liveness


def test_liveness():
    response = liveness()
    assert response["status"] == "alive"
