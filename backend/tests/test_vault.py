import uuid

from .conftest import envelope


def test_item_crud(client, make_account):
    acct = make_account()
    assert client.get("/api/vault/items", headers=acct.headers).json() == []

    item = acct.create_item()
    assert item["revision"] == 1
    listed = client.get("/api/vault/items", headers=acct.headers).json()
    assert [i["id"] for i in listed] == [item["id"]]

    new_data = envelope(64)
    updated = client.put(f"/api/vault/items/{item['id']}", json={"data": new_data, "revision": 1}, headers=acct.headers)
    assert updated.status_code == 200
    assert updated.json()["revision"] == 2
    assert updated.json()["data"] == new_data

    assert client.delete(f"/api/vault/items/{item['id']}", headers=acct.headers).status_code == 204
    assert client.get("/api/vault/items", headers=acct.headers).json() == []
    assert client.delete(f"/api/vault/items/{item['id']}", headers=acct.headers).status_code == 404


def test_stale_revision_is_rejected(client, make_account):
    acct = make_account()
    item = acct.create_item()
    url = f"/api/vault/items/{item['id']}"
    assert client.put(url, json={"data": envelope(), "revision": 1}, headers=acct.headers).status_code == 200
    stale = client.put(url, json={"data": envelope(), "revision": 1}, headers=acct.headers)
    assert stale.status_code == 409


def test_duplicate_item_id_is_rejected(client, make_account):
    acct = make_account()
    item = acct.create_item()
    dup = client.post("/api/vault/items", json={"id": item["id"], "data": envelope()}, headers=acct.headers)
    assert dup.status_code == 409


def test_users_cannot_access_each_others_items(client, make_account):
    alice = make_account("alice@example.com")
    bob = make_account("bob@example.com")
    item = alice.create_item()
    url = f"/api/vault/items/{item['id']}"

    assert client.get("/api/vault/items", headers=bob.headers).json() == []
    assert client.put(url, json={"data": envelope(), "revision": 1}, headers=bob.headers).status_code == 404
    assert client.delete(url, headers=bob.headers).status_code == 404
    # Alice's item is untouched.
    assert client.get("/api/vault/items", headers=alice.headers).json()[0]["revision"] == 1


def test_plaintext_payloads_are_rejected(client, make_account):
    acct = make_account()
    resp = client.post(
        "/api/vault/items",
        json={"id": str(uuid.uuid4()), "data": '{"password": "hunter2"}'},
        headers=acct.headers,
    )
    assert resp.status_code == 422
