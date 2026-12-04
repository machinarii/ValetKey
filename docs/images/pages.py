"""Write the pages for the README's phone walk-through as HTML files, with a made-up service.

  python3 docs/images/pages.py OUT_DIR      run from the repository root

The pages come from the real page code: the entry page, the page shown after a key is stored, the
route approval page (served by an entry service started the way its tests start it, with a stand-in
approval worker), the page after approval, and the same two pages for an update of ValetKey's own
code on a bellhop. No vault, no network, no real name. Development only."""
import datetime, hashlib, re, sys, tempfile, time
from pathlib import Path
from unittest import mock
sys.path.insert(0, ".")
from broker import broker_entry as be
from broker.brokerlib.requests_store import RequestsStore
from broker.tests import test_broker_entry as T

out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
template = open("broker/entry-page.html").read()
tmp = Path(tempfile.mkdtemp()); (tmp / "routes.toml").write_text("")

class NoVault:
    def vault(self, org):
        return [], {}

def page(title, body):
    return template.replace("Credential entry", title).replace("{{result}}", "").replace("{{pending}}", body)

store = RequestsStore(tmp / "a.json")
r = store.create("trackboard-api-key", "local", None, "password", "Trackboard issue tracker, for the planning agent", False, requester="devbox")
ctx = {"store": store, "entry": NoVault(), "prefix": "/entry", "page_token": "t", "clock": time.time, "routes_path": str(tmp / "routes.toml")}
(out / "1-entry.html").write_text(page("Credential entry", be.render_lists(ctx)[0]))

store.set_status(r.id, "stored", "stored trackboard-api-key in local-org")
store.set_access(r.id, {"expires": (datetime.date.today() + datetime.timedelta(days=365)).isoformat(), "routes": []})
(out / "2-stored.html").write_text(page("Key stored", be.render_access(ctx, store.get(r.id))))

t = T.BrokerEntryTest("test_join_review_page_names_the_route_and_its_machines")
t.setUp(); t.start()
rpc, key = be.approval_rpc, b"synthetic front key"
t.srv.ctx["approval_front"] = key
spec = {"name": "trackboard", "org": "local", "item": "trackboard-api-key", "upstream": "https://mcp.trackboard.example",
        "methods": ["POST"], "paths": ["/mcp"], "tools": "read-only"}
t.srv.ctx["approval_rpc"] = mock.Mock(return_value=(200, {"node": "devbox", "spec": spec, "state": "pending", "expires": t.now + 840}))
path = "/approve/" + "b" * 40
review = t.req(path, peer=T.OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, T.OWNER_IP)})[2]
(out / "3-approve.html").write_bytes(review)
form = {"token": re.search(rb'name="token" value="([0-9a-f]+)"', review)[1].decode(), "code": "482915", "lasts": "604800"}
t.srv.ctx["approval_rpc"].return_value = (200, "Access approved\n`devbox` can use the route `trackboard` for 7 days.\n"
                                          "The key stays on the broker.")
(out / "4-active.html").write_bytes(t.req(path, "POST", peer=T.OWNER_IP, form=form,
                                          headers={rpc.HEADER: rpc.proof(key, "POST", path, T.OWNER_IP)})[2])

old, new = (hashlib.sha1(word).hexdigest() for word in (b"installed", b"newer"))  # made-up commit names
update = {"code": "bellhop", "repo": "example/valetkey", "from": old, "to": new,
          "count": 3, "titles": ["Bellhop: check shows the certificate's days left", "Fix a timeout in the tool list",
                                 "Docs: updating the bellhop"]}
t.srv.ctx["approval_rpc"].return_value = (200, {"node": "valetkey-bellhop", "spec": update, "state": "pending",
                                                "expires": t.now + 6 * 86400})
path = "/approve/" + "c" * 40
review = t.req(path, peer=T.OWNER_IP, headers={rpc.HEADER: rpc.proof(key, "GET", path, T.OWNER_IP)})[2]
(out / "5-update.html").write_bytes(review)
form = {"token": re.search(rb'name="token" value="([0-9a-f]+)"', review)[1].decode(), "code": "730164"}
t.srv.ctx["approval_rpc"].return_value = (200, "Update approved\nThe bellhop installs it within the hour, and puts its "
                                          "previous code back if it does not come up. Nothing more to do.")
(out / "6-updated.html").write_bytes(t.req(path, "POST", peer=T.OWNER_IP, form=form,
                                           headers={rpc.HEADER: rpc.proof(key, "POST", path, T.OWNER_IP)})[2])
t.doCleanups()
print("wrote", sorted(p.name for p in out.glob("*.html")))
