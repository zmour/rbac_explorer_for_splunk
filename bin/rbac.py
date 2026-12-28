"""| rbac [view=roles|users|indexes|review|attest] [stale_days=90] [user=<u> decision=keep|revoke comment=<text>]"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from splunklib.searchcommands import Configuration, GeneratingCommand, Option, dispatch, validators  # noqa: E402

import rbac_lib as rl  # noqa: E402
import splunkrest as sr  # noqa: E402


@Configuration(distributed=False, type="reporting")
class RbacCommand(GeneratingCommand):
    view = Option(require=False, default="roles", validate=validators.Set("roles", "users", "indexes", "review", "attest"))
    stale_days = Option(require=False, default=90, validate=validators.Integer(1, 3650))
    user = Option(require=False, default=None)
    decision = Option(require=False, default=None, validate=validators.Set("keep", "revoke", "change"))
    comment = Option(require=False, default="")

    def generate(self):
        rest = sr.Rest(self.service)
        try:
            roles = rl.load_roles(rest.entries("/services/authorization/roles"))
            users = rl.load_users(rest.entries("/services/authentication/users"))
            if self.view == "roles":
                rows = rl.role_rows(roles, users)
            elif self.view == "users":
                rows = rl.user_rows(roles, users, stale_days=self.stale_days)
            elif self.view == "indexes":
                names = [e["name"] for e in rest.entries("/services/data/indexes", datatype="all")]
                rows = rl.index_rows(roles, users, names)
            elif self.view == "review":
                rows = rl.findings(roles, users, stale_days=self.stale_days)
            else:
                rows = [self._attest(rest, users)]
        except Exception as e:
            self.write_error("rbac: {}", e)
            return
        for r in rows:
            yield r

    def _attest(self, rest, users):
        u = next((x for x in users if x["name"] == self.user), None)
        if not u or not self.decision:
            raise ValueError("view=attest needs user=<existing user> and decision=keep|revoke|change")
        doc = {"user": u["name"], "roles": ",".join(u["roles"]), "decision": self.decision, "comment": self.comment or "",
               "reviewer": self.metadata.searchinfo.username, "time": int(time.time())}
        doc["_key"] = rest.kv_save(rl.APP, rl.ATTEST, doc)
        return doc


if __name__ == "__main__":
    dispatch(RbacCommand, sys.argv, sys.stdin, sys.stdout, __name__)
