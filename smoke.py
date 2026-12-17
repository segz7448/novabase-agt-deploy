#!/usr/bin/env python3
"""Run NOVABASE integration checks in an isolated, loopback-only test instance."""

import argparse
import http.client
import json
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

HOST = "127.0.0.1"


def expect(condition, message):
    if not condition:
        raise RuntimeError(message)


class Instance:
    def __init__(self, port):
        self.port = port

    def request(self, method, path, data=None, token=None, status=200, key=None, extra_headers=None):
        headers = {"Content-Type": "application/json", **(extra_headers or {})}
        if token:
            headers["Authorization"] = token
        if key is not None:
            headers["Idempotency-Key"] = key
        r = Request(
            f"http://{HOST}:{self.port}{path}",
            data=json.dumps(data).encode() if data is not None else None,
            headers=headers,
            method=method,
        )
        try:
            response = urlopen(r, timeout=6)
        except HTTPError as error:
            response = error
        with response:
            raw = response.read()
            expect(response.status == status, f"{method} {path}: expected {status}, got {response.status}: {raw[:300]!r}")
            return json.loads(raw) if raw else None

    def auth(self, collection, email, password):
        return self.request("POST", f"/api/collections/{collection}/auth-with-password", {
            "identity": email, "password": password,
        })["token"]

    def attach(self, topic):
        conn, stream, client_id = self.open_realtime()
        try:
            self.request("POST", "/api/realtime", {"clientId": client_id, "subscriptions": [topic]}, status=204)
        except BaseException:
            stream.close()
            conn.close()
            raise
        return conn, stream

    def open_realtime(self):
        conn = http.client.HTTPConnection(HOST, self.port, timeout=6)
        try:
            conn.request("GET", "/api/realtime")
            stream = conn.getresponse()
            expect(stream.status == 200, "SSE did not open")
            event, data = read_event(stream)
            expect(event == "PB_CONNECT", "SSE connection handshake missing")
        except BaseException:
            conn.close()
            raise
        return conn, stream, data["clientId"]


def read_event(stream):
    fields = {}
    while True:
        raw = stream.readline()
        expect(raw, "SSE closed before expected notification")
        line = raw.decode().rstrip("\r\n")
        if not line:
            if fields:
                return fields["event"], json.loads(fields["data"])
            continue
        name, _, value = line.partition(":")
        fields[name] = value.lstrip()


def verify_rules(server, admin):
    accounts = []
    for label in ("owner", "peer"):
        email = f"{label}@example.test"
        password = secrets.token_hex(20)
        user = server.request("POST", "/api/collections/users/records", {
            "email": email, "password": password, "passwordConfirm": password,
        }, token=admin)
        accounts.append((user["id"], server.auth("users", email, password)))
    owner, owner_token = accounts[0]
    _, peer_token = accounts[1]
    own = '@request.auth.id != "" && owner = @request.auth.id'
    server.request("POST", "/api/collections", {
        "name": "local_notes", "type": "base",
        "fields": [
            {"name": "owner", "type": "text", "required": True},
            {"name": "text", "type": "text", "required": True},
        ],
        "listRule": own, "viewRule": own,
        "createRule": '@request.auth.id != "" && @request.body.owner = @request.auth.id',
        "updateRule": own + " && @request.body.owner:changed = false", "deleteRule": own,
    }, token=admin)
    path = "/api/collections/local_notes/records"
    note = server.request("POST", path, {"owner": owner, "text": "Local fixture"}, token=owner_token)
    record = path + "/" + note["id"]
    expect(server.request("GET", path, token=owner_token)["totalItems"] == 1, "owner cannot list note")
    expect(server.request("GET", path, token=peer_token)["totalItems"] == 0, "peer could list someone else's note")
    expect(server.request("GET", path)["totalItems"] == 0, "guest could list a private note")
    server.request("GET", record, token=owner_token)
    server.request("GET", record, status=404)
    server.request("PATCH", record, {"text": "should not save"}, token=peer_token, status=404)
    server.request("POST", path, {"owner": owner, "text": "should not save"}, token=peer_token, status=400)
    server.request("PATCH", record, {"text": "Updated by owner"}, token=owner_token)
    print("PASS rules: owner can create/read/update; peer and guest cannot access the private record")
    return accounts


def verify_presence(server, admin, accounts):
    (owner, owner_token), (peer, peer_token) = accounts
    path = "/api/novabase/presence"
    room_path = "/api/collections/_nb_presence_rooms/records"
    topic = "novabase/presence/local-room"
    rule = f'@request.auth.id = "{owner}" || @request.auth.id = "{peer}"'
    room = server.request("POST", room_path, {"name": "local-room", "access_rule": rule}, token=admin)
    server.request("POST", room_path, {"name": "private"}, token=admin)
    server.request("POST", room_path, {"name": "invalid", "access_rule": "x ==== y"}, token=admin)
    server.request("GET", path, status=401)
    server.request("GET", path, token=owner_token, status=403)
    server.request("GET", path, token=admin)
    server.request("GET", path + "/local-room", status=401)
    for room_name in ("private", "invalid", "missing"):
        server.request("GET", path + "/" + room_name, token=owner_token, status=403)

    connections = []

    def connect():
        conn, stream, cid = server.open_realtime()
        connections.append((conn, stream))
        return stream, cid

    def subscribe(cid, subscriptions, token=None, status=204):
        server.request("POST", "/api/realtime", {"clientId": cid, "subscriptions": subscriptions}, token=token, status=status)

    try:
        _, guest = connect()
        for denied in ("novabase/presence", topic + "?options={}"):
            subscribe(guest, [denied], status=403)
        observer, observer_id = connect()
        subscribe(observer_id, ["novabase/presence"], token=owner_token, status=403)
        subscribe(observer_id, ["novabase/presence/private"], token=owner_token, status=403)
        subscribe(observer_id, [topic], token=owner_token)
        self_join = read_event(observer)[1]
        expect(self_join["type"] == "join" and self_join["user"]["id"] == owner, "room self-join missing")
        peer_stream, peer_connection = connect()
        subscribe(peer_connection, [topic], token=peer_token)
        peer_join = read_event(observer)[1]
        expect(peer_join["type"] == "join" and peer_join["user"]["id"] == peer and peer_join["online"] == 2, "room peer join missing")
        read_event(peer_stream)
        _, second = connect()
        subscribe(second, [topic], token=peer_token)
        roster = server.request("GET", path + "/local-room", token=owner_token)
        expect(roster["online"] == 2, "presence counts user tabs separately")
        entry = next(u for u in roster["users"] if u["id"] == peer)
        expect(entry["connections"] == 2 and not entry.get("name"), "private email fallback leaked or wrong tab count")
        server.request("PATCH", room_path + "/" + room["id"], {"access_rule": f'@request.auth.id = "{owner}"'}, token=admin)
        leave = read_event(observer)[1]
        expect(leave["type"] == "leave" and leave["user"]["id"] == peer and leave["online"] == 1, "policy revocation did not update roster")
        server.request("GET", path + "/local-room", token=peer_token, status=403)
        subscribe(peer_connection, [topic], token=peer_token, status=403)
    finally:
        for conn, stream in connections:
            stream.close()
            conn.close()
    print("PASS presence: guests and nonmembers denied, fail-closed rules, one user across tabs, private email omitted, live policy revocation")


def verify_reconnect(server, admin):
    topic = "broadcast/local_fixture"
    server.request("POST", "/api/collections/_nb_channels/records", {"name": "local_fixture", "history": 4}, token=admin)
    path = "/api/novabase/broadcast/local_fixture"

    def publish(payload):
        return server.request("POST", path, {"event": "fixture", "payload": payload})["id"]

    conn, stream = server.attach(topic)
    try:
        first = publish("true")
        event, message = read_event(stream)
        expect(event == topic and message["id"] == first and message["payload"] == "true", "live event did not match publish")
    finally:
        stream.close()
        conn.close()
    second, third = publish(2), publish(3)
    conn, stream = server.attach(topic)
    try:
        fourth = publish(4)
        _, live = read_event(stream)
        page = server.request("GET", f"{path}/history?after={first}&limit=1")
        expect([x["id"] for x in page["messages"]] == [second] and page["hasMore"], "first recovery page lost a message")
        page = server.request("GET", f"{path}/history?after={page['nextCursor']}")
        expect([x["id"] for x in page["messages"]] == [third, fourth] and not page["hasMore"], "second recovery page was incomplete")
        expect(live["id"] == fourth, "live and replay messages cannot be deduplicated")
        publish(5)
        gap = server.request("GET", f"{path}/history?after={first}", status=409)
        expect(gap["data"]["code"] == "history_gap", "unavailable cursor did not report a gap")
    finally:
        stream.close()
        conn.close()
    print("PASS realtime: real SSE disconnect and reconnect, ordered replay, duplicate ID and explicit history gap")


def verify_database_broadcast(server, admin, accounts):
    (owner, token), (_, peer_token) = accounts
    channels = "/api/collections/_nb_channels/records"
    options = {"name": "database-fixture", "history": 6, "subscribe_authenticated_only": True,
               "subscribe_rule": f'@request.auth.id = "{owner}"', "publish_superuser_only": True}
    channel = server.request("POST", channels, options, token=admin)
    public = server.request("POST", channels, {"name": "database-public"}, token=admin)
    source = server.request("GET", "/api/collections/local_notes", token=admin)
    routes = "/api/collections/_nb_broadcast_routes/records"
    rule = {"source_collection": source["id"], "channel": channel["id"],
            "events": ["create", "update", "delete"], "enabled": True}
    server.request("POST", routes, {**rule, "channel": public["id"]}, token=admin, status=400)
    route = server.request("POST", routes, rule, token=admin)
    server.request("PATCH", channels + "/" + channel["id"], {"subscribe_authenticated_only": False}, token=admin, status=400)
    realtime, stream, cid = server.open_realtime()
    topic = "broadcast/database-fixture"
    replay = "/api/novabase/broadcast/database-fixture/history"
    sub = {"clientId": cid, "subscriptions": [topic]}
    try:
        server.request("GET", replay, status=403)
        server.request("GET", replay, token=peer_token, status=403)
        server.request("POST", "/api/realtime", sub, status=403)
        server.request("POST", "/api/realtime", sub, token=peer_token, status=403)
        server.request("POST", "/api/realtime", sub, token=token, status=204)
        endpoint = "/api/collections/local_notes/records"
        rec = server.request("POST", endpoint, {"owner": owner, "text": "Never broadcast the row body"}, token=token)
        server.request("PATCH", endpoint + "/" + rec["id"], {"text": "Still private"}, token=token)
        server.request("DELETE", endpoint + "/" + rec["id"], token=token, status=204)
        live = [read_event(stream) for _ in range(3)]
        expect(all(t == topic for t, _ in live), "database message used the wrong topic")
        for t, msg in live:
            expect(msg["payload"] == {"collection": "local_notes", "collectionId": source["id"], "recordId": rec["id"]}, "database event exposed raw row or lost metadata")
        page = server.request("GET", replay, token=token)
        expect([m["event"] for m in page["messages"]] == ["record.create", "record.update", "record.delete"], "database replay did not preserve committed changes")
        server.request("PATCH", routes + "/" + route["id"], {"enabled": False}, token=admin)
        server.request("PATCH", channels + "/" + channel["id"], {"subscribe_authenticated_only": False, "subscribe_rule": ""}, token=admin)
        expect(not server.request("GET", replay)["messages"], "old database events leaked on reopened channel")
    finally:
        stream.close()
        realtime.close()
    print("PASS database broadcasts: opted-in SQLite record events, restricted SSE and replay, metadata only, replay cleared before opening channel")


def verify_policy_templates(server, admin, accounts):
    (owner, owner_token), (peer, peer_token) = accounts
    endpoint = "/api/novabase/policy-templates"
    server.request("GET", endpoint, status=401)
    server.request("GET", endpoint, token=owner_token, status=403)
    templates = server.request("GET", endpoint, token=admin)
    expect({t["id"] for t in templates} == {"admin-only", "authenticated-read", "public-read", "owner", "role-read"}, "policy templates incomplete")
    users = server.request("GET", "/api/collections/users", token=admin)
    notes = server.request("POST", "/api/collections", {"name": "managed_notes", "type": "base", "fields": [
        {"name": "owner", "type": "relation", "maxSelect": 1, "collectionId": users["id"], "required": True},
    ]}, token=admin)
    record_path = "/api/collections/managed_notes/records"
    preview = {"template": "owner", "collection": notes["id"], "ownerField": "owner"}
    rules = server.request("POST", endpoint + "/preview", preview, token=admin)
    server.request("POST", record_path, {"owner": owner}, token=owner_token, status=403)
    server.request("PATCH", "/api/collections/" + notes["id"], rules, token=admin)
    record = server.request("POST", record_path, {"owner": owner}, token=owner_token)
    item = record_path + "/" + record["id"]
    server.request("GET", item, token=peer_token, status=404)
    server.request("PATCH", item, {"owner": peer}, token=owner_token, status=404)
    roles = "/api/collections/_nb_roles/records"
    assigns = "/api/collections/_nb_role_assignments/records"
    role = server.request("POST", roles, {"name": "reviewer"}, token=admin)
    other = server.request("POST", roles, {"name": "other"}, token=admin)
    server.request("POST", assigns, {"role": role["id"], "auth_collection": users["id"], "member": peer}, token=peer_token, status=403)
    assignment = server.request("POST", assigns, {"role": role["id"], "auth_collection": users["id"], "member": owner}, token=admin)
    server.request("POST", assigns, {"role": other["id"], "auth_collection": users["id"], "member": peer}, token=admin)
    rules = server.request("POST", endpoint + "/preview", {"template": "role-read", "collection": notes["id"], "roleId": role["id"]}, token=admin)
    server.request("PATCH", "/api/collections/" + notes["id"], rules, token=admin)
    server.request("GET", item, token=owner_token)
    expect(server.request("GET", record_path, token=owner_token)["totalItems"] == 1, "role member cannot list records")
    expect(server.request("GET", record_path, token=peer_token)["totalItems"] == 0, "different role got list access")
    server.request("GET", item, token=peer_token, status=404)
    server.request("GET", item, status=404)
    server.request("DELETE", assigns + "/" + assignment["id"], token=admin, status=204)
    server.request("GET", item, token=owner_token, status=404)
    server.request("DELETE", roles + "/" + other["id"], token=admin, status=204)
    expect(server.request("GET", assigns, token=admin)["totalItems"] == 0, "deleted role left a stale assignment")
    print("PASS policy templates and roles: preview only, ownership protected, roles assigned by admin and revoked without re-login")


def verify_vector_buckets(server, accounts):
    (_, owner_token), (_, peer_token) = accounts
    endpoint = "/api/novabase/vector-buckets"
    server.request("GET", endpoint, status=401)
    path = endpoint + "/texts"
    fields = {"dimensions": 2, "metric": "cosine"}
    server.request("POST", path, fields, token=owner_token, status=201)
    server.request("POST", path, fields, token=peer_token, status=201)
    server.request("PUT", path + "/items/near", {"vector": [1, 0]}, token=owner_token, status=204)
    server.request("PUT", path + "/items/far", {"vector": [0, 1]}, token=owner_token, status=204)
    server.request("PUT", path + "/items/bad", {"vector": [1, 0, 0]}, token=owner_token, status=400)
    server.request("PUT", path + "/items/zero", {"vector": [0, 0]}, token=owner_token, status=400)
    server.request("GET", path + "/items/near", token=peer_token, status=404)
    result = server.request("POST", path + "/search", {"vector": [1, 0]}, token=owner_token)
    expect([r["key"] for r in result["items"]] == ["near", "far"], "wrong exact vector order")
    expect(not server.request("POST", path + "/search", {"vector": [1, 0]}, token=peer_token)["items"], "cross-owner vector search leak")
    server.request("DELETE", path + "/items/far", token=owner_token, status=204)
    server.request("DELETE", path, token=owner_token, status=204)
    server.request("POST", path, fields, token=owner_token, status=201)
    expect(not server.request("POST", path + "/search", {"vector": [1, 0]}, token=owner_token)["items"], "recreated bucket inherited deleted items")
    print("PASS vector buckets: exact ranking, fixed dimensions, owner isolation, and cascading delete")


def verify_retry_publish(server, admin):
    name = "retry_fixture"
    topic = "broadcast/" + name
    channel_path = "/api/collections/_nb_channels/records"
    server.request("POST", channel_path, {"name": name, "history": 0}, token=admin)
    server.request("POST", channel_path, {"name": "retry_other", "history": 5}, token=admin)
    path = "/api/novabase/broadcast/" + name
    body = {"event": "original", "payload": {"fixture": 1}}
    key = secrets.token_hex(16)
    server.request("POST", path, body, status=401, key=key)
    conn, stream = server.attach(topic)
    try:
        from concurrent.futures import ThreadPoolExecutor
        publish = lambda: server.request("POST", path, body, token=admin, key=key)
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda _: publish(), range(6)))
        expect(all(item == results[0] for item in results), "concurrent requests did not return one result")
        _, first = read_event(stream)
        expect(first["id"] == results[0]["id"], "first SSE event did not match the publish result")
        conflict = server.request("POST", path, {"event": "changed"}, token=admin, status=409, key=key)
        expect(conflict["data"]["code"] == "idempotency_conflict", "mismatched retry did not report conflict")
        other = server.request("POST", "/api/novabase/broadcast/retry_other", body, token=admin, key=key)
        expect(other["id"] != first["id"], "key leaked across channels")
        marker = server.request("POST", path, {"event": "marker"}, token=admin)
        _, next_message = read_event(stream)
        expect(next_message["id"] == marker["id"], "a retried request dispatched a second SSE event")
        # A timeout after the marker verifies none of the concurrent repeats dispatched later.
        if conn.sock:
            conn.sock.settimeout(0.25)
            try:
                read_event(stream)
            except TimeoutError:
                pass
            else:
                raise RuntimeError("an extra SSE event was dispatched")
    finally:
        stream.close()
        conn.close()
    print("PASS retry-safe publish: 6 concurrent authenticated POSTs, one ID and one live event with replay off; changed body gets 409 and channel scopes are separate")


def verify_flags(server, admin, accounts):
    path = "/api/novabase/flags/local_checkout"
    initial = {"defaultEnabled": False, "rolloutEnabled": True, "rolloutPercent": 0, "expectedVersion": 0}
    server.request("PUT", path, initial, token=accounts[0][1], status=403)
    server.request("GET", path + "/evaluate", status=401)
    v1 = server.request("PUT", path, initial, token=admin)
    expect(v1["version"] == 1, "flag was not versioned on creation")

    def values(version):
        out = []
        for _, token in accounts:
            result = server.request("GET", path + "/evaluate", token=token)
            expect(result["version"] == version, "client did not read active version")
            out.append(result["enabled"])
        return out

    expect(values(1) == [False, False], "zero-percent rollout did not use the default")
    v2 = server.request("PUT", path, {**initial, "rolloutPercent": 50, "expectedVersion": 1}, token=admin)
    first = values(v2["version"])
    expect(first == values(2), "cohort assignment was not stable")
    server.request("PUT", path, {**initial, "rolloutPercent": 100, "expectedVersion": 2}, token=admin)
    expect(values(3) == [True, True], "100-percent rollout did not enable the flag")
    server.request("POST", path + "/rollback", {"version": 1, "expectedVersion": 2}, token=admin, status=409)
    restored = server.request("POST", path + "/rollback", {"version": 1, "expectedVersion": 3}, token=admin)
    expect(restored["version"] == 4 and restored["restoredFrom"] == 1, "rollback did not publish a new revision")
    expect(values(4) == [False, False], "rollback did not restore the previous configuration")
    history = server.request("GET", path + "/history", token=admin)["versions"]
    expect([v["version"] for v in history] == [4, 3, 2, 1] and all(v["actor"] for v in history), "version history or audit actor missing")
    server.request("GET", path + "/history", token=accounts[0][1], status=403)
    print("PASS feature flags: stable 50% cohort, 0% and 100% boundaries, stale rollback blocked, audited rollback restored the previous version")


def verify_notifications(server, admin):
    monitors = "/api/collections/_nb_log_monitors/records"
    evaluate = "/api/novabase/log-monitors/evaluate"
    history = "/api/novabase/log-monitors/notifications"
    follow = "/api/novabase/queues/monitor-notify.fixture/dequeue"
    opts = {"enabled": True, "metric": "http_5xx_count", "threshold": 1, "window_minutes": 5, "min_requests": 1}
    server.request("GET", history, status=401)
    server.request("POST", monitors, {**opts, "name": "Invalid queue", "notification_queue": "monitor-notify.missing"}, token=admin, status=400)
    plain = server.request("POST", monitors, {**opts, "name": "Checkout preview"}, token=admin)
    q = server.request("POST", "/api/collections/_nb_queues/records", {
        "name": "monitor-notify.fixture", "handler_type": "pull", "max_attempts": 1,
    }, token=admin)
    queued = server.request("POST", monitors, {**opts, "name": "Queued checkout alerts", "notification_queue": q["name"]}, token=admin)
    server.request("GET", "/nb-smoke-503", status=503)
    deadline = time.monotonic() + 13
    while True:
        server.request("POST", evaluate, token=admin)
        events = server.request("GET", history, token=admin)["notifications"]
        if len(events) == 2:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError("expected monitor alerts did not appear after request-log settling")
        time.sleep(1)
    by_id = {n["monitorId"]: n for n in events}
    skipped, queued_firing = by_id[plain["id"]], by_id[queued["id"]]
    expect(skipped["status"] == "not_configured" and "jobId" not in skipped, "unconfigured monitor dispatched externally")
    expect(queued_firing["status"] == "pending" and queued_firing["transition"] == "firing", "firing job was not queued")
    server.request("POST", evaluate, token=admin)
    jobs = server.request("POST", follow, {"n": 10}, token=admin)["jobs"]
    expect(len(jobs) == 1 and jobs[0]["id"] == queued_firing["jobId"], "repeat evaluation created extra jobs")
    payload = jobs[0]["payload"]
    expect(payload["notificationId"] == queued_firing["id"] and payload["transition"] == "firing", "queue handler got the wrong payload")
    server.request("POST", f'/api/novabase/jobs/{jobs[0]["id"]}/ack', {"result": "sandbox-only worker"}, token=admin)
    for monitor in (plain, queued):
        server.request("PATCH", monitors + "/" + monitor["id"], {"threshold": 1000000}, token=admin)
    server.request("POST", evaluate, token=admin)
    jobs = server.request("POST", follow, {"n": 10}, token=admin)["jobs"]
    expect(len(jobs) == 1 and jobs[0]["payload"]["transition"] == "recovered", "recovery did not queue one notification")
    server.request("POST", f'/api/novabase/jobs/{jobs[0]["id"]}/nack', {"error": "sandbox-only worker test failure"}, token=admin)
    events = server.request("GET", history, token=admin)["notifications"]
    expect(len(events) == 4, "delivery history did not persist four transitions")
    lookup = {(n["monitorId"], n["transition"]): n for n in events}
    delivered, failed = lookup[queued["id"], "firing"], lookup[queued["id"], "recovered"]
    expect(delivered["status"] == "done" and delivered["attempts"] == 1, "delivery history missed the ACK")
    expect(failed["status"] == "dead" and failed["attempts"] == 1, "delivery history missed the terminal failure")
    expect(lookup[plain["id"], "recovered"]["status"] == "not_configured", "unconfigured recovery was not recorded")
    server.request("DELETE", "/api/collections/_nb_jobs/records/" + delivered["jobId"], token=admin, status=204)
    events = server.request("GET", history, token=admin)["notifications"]
    expect(any(n["id"] == delivered["id"] and n["status"] == "done" for n in events), "finished job cleanup erased its final state")
    print("PASS monitor notifications: real HTTP 503, one firing and one recovery per monitor, ACK and terminal failure in history, and no external destination")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="path to the NOVABASE binary built from ./examples/base")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    email, password = "test-admin@example.test", secrets.token_hex(20)
    with tempfile.TemporaryDirectory(prefix="novabase-smoke-") as temp:
        root = Path(temp)
        data = root / "data"
        hooks, migrations, functions = (root / name for name in ("hooks", "migrations", "functions"))
        for directory in (hooks, migrations, functions):
            directory.mkdir()
        (hooks / "fixture.pb.js").write_text('routerAdd("GET", "/nb-smoke-503", (e) => e.json(503, { fixture: true }));\n')
        options = ["--dir", str(data), "--hooksDir", str(hooks), "--migrationsDir", str(migrations), "--functionsDir", str(functions), "--hooksWatch=false"]
        setup = subprocess.run([str(binary), "superuser", "upsert", email, password, *options], cwd=root, capture_output=True)
        expect(setup.returncode == 0, "failed to initialize the temporary test instance")
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            port = sock.getsockname()[1]
        log = root / "server.log"
        with log.open("wb") as sink:
            process = subprocess.Popen([str(binary), "serve", *options, "--http", f"{HOST}:{port}"], cwd=root, stdout=sink, stderr=subprocess.STDOUT)
            try:
                server = Instance(port)
                for _ in range(60):
                    expect(process.poll() is None, "temporary server exited before becoming healthy")
                    try:
                        server.request("GET", "/api/health")
                        break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("temporary server did not become healthy")
                admin = server.auth("_superusers", email, password)
                accounts = verify_rules(server, admin)
                verify_presence(server, admin, accounts)
                verify_reconnect(server, admin)
                verify_database_broadcast(server, admin, accounts)
                verify_policy_templates(server, admin, accounts)
                verify_vector_buckets(server, accounts)
                verify_retry_publish(server, admin)
                verify_flags(server, admin, accounts)
                verify_notifications(server, admin)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
    print("PASS isolated instance stopped and temporary data removed")


if __name__ == "__main__":
    main()
