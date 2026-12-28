"""Splunk RBAC model: effective capabilities and indexes per role and user, index matrix, risk findings."""
import fnmatch
import time

APP = "rbac_explorer_for_splunk"
ATTEST = "rbac_attestations"
PRIVILEGED = {
    "admin_all_objects": "edit any knowledge object of any user", "edit_roles": "change roles and capabilities",
    "edit_roles_grantable": "grant roles", "edit_user": "create and edit users", "change_authentication": "change authentication settings",
    "edit_tokens_all": "manage every authentication token", "delete_by_keyword": "delete indexed data", "can_delete": "delete indexed data",
    "edit_authentication_extensions": "edit authentication extensions", "edit_server": "change server settings",
    "install_apps": "install apps", "edit_indexes": "create and change indexes", "run_dangerous_command": "run risky SPL commands",
    "edit_encryption_key_provider": "change encryption keys"}
ADMIN_ROLES = ("admin", "sc_admin")


def _list(v):
    if v in (None, ""):
        return []
    return [x for x in (v if isinstance(v, list) else str(v).split(";")) if x]


def load_roles(entries):
    roles = {}
    for e in entries:
        c = e.get("content") or {}
        roles[e["name"]] = {"imported": _list(c.get("imported_roles")), "caps": set(_list(c.get("capabilities"))),
                            "indexes": set(_list(c.get("srchIndexesAllowed"))), "default_indexes": _list(c.get("srchIndexesDefault")),
                            "filter": c.get("srchFilter") or "", "jobs_quota": c.get("srchJobsQuota"), "time_win": c.get("srchTimeWin"),
                            "disk_quota": c.get("srchDiskQuota")}
    return roles


def chain(roles, name, seen=None):
    """All roles reached from name through imported_roles (name included), cycle safe."""
    seen = seen if seen is not None else []
    if name in seen or name not in roles:
        return seen
    seen.append(name)
    for r in roles[name]["imported"]:
        chain(roles, r, seen)
    return seen


def effective(roles, names):
    caps, idx, via = set(), set(), []
    for n in names:
        for r in chain(roles, n):
            if r not in via:
                via.append(r)
            caps |= roles[r]["caps"]
            idx |= roles[r]["indexes"]
    return caps, idx, via


def index_allowed(patterns, index):
    for p in patterns:
        if p == "*" and index.startswith("_"):
            continue  # '*' never covers internal indexes
        if fnmatch.fnmatchcase(index, p):
            return True
    return False


def role_rows(roles, users):
    members = {}
    for u in users:
        for r in u["roles"]:
            members.setdefault(r, []).append(u["name"])
    out = []
    for name in sorted(roles):
        caps, idx, via = effective(roles, [name])
        out.append({"role": name, "imported_roles": roles[name]["imported"] or None, "inheritance": " > ".join(via),
                    "direct_capabilities": len(roles[name]["caps"]), "effective_capabilities": len(caps),
                    "privileged_capabilities": sorted(caps & set(PRIVILEGED)) or None, "searchable_indexes": sorted(idx) or None,
                    "search_filter": roles[name]["filter"], "users": len(members.get(name, [])),
                    "capabilities": sorted(caps) or None})
    return out


def user_rows(roles, users, now=None, stale_days=90):
    now = now or time.time()
    out = []
    for u in users:
        caps, idx, via = effective(roles, u["roles"])
        last = u.get("last_login")
        out.append({"user": u["name"], "type": u["type"], "realname": u.get("realname") or "", "email": u.get("email") or "",
                    "roles": u["roles"] or None, "all_roles": via or None, "effective_capabilities": len(caps),
                    "privileged_capabilities": sorted(caps & set(PRIVILEGED)) or None, "searchable_indexes": sorted(idx) or None,
                    "is_admin": "true" if set(via) & set(ADMIN_ROLES) else "false",
                    "last_login": time.strftime("%Y-%m-%d", time.gmtime(last)) if last else "",
                    "inactive": "true" if u["type"] == "Splunk" and (not last or now - last > stale_days * 86400) else "false"})
    return out


def index_rows(roles, users, indexes):
    out = []
    for i in sorted(indexes):
        rs = sorted(r for r in roles if index_allowed(effective(roles, [r])[1], i))
        us = sorted(u["name"] for u in users if index_allowed(effective(roles, u["roles"])[1], i))
        out.append({"index": i, "roles": rs or None, "role_count": len(rs), "users": us[:200] or None, "user_count": len(us)})
    return out


def findings(roles, users, now=None, stale_days=90):
    now = now or time.time()
    out = []

    def add(sev, finding, subject, detail):
        out.append({"severity": sev, "finding": finding, "subject": subject, "detail": detail})

    for name in sorted(roles):
        if name in ADMIN_ROLES:
            continue
        caps, idx, via = effective(roles, [name])
        inherited_admin = [r for r in via[1:] if r in ADMIN_ROLES]
        if inherited_admin:
            add("high", "role inherits an admin role", name, "imports " + ", ".join(inherited_admin))
        for cap in sorted(caps & set(PRIVILEGED)):
            add("medium", "privileged capability on a non-admin role", name, "{}: {}".format(cap, PRIVILEGED[cap]))
        if "*" in idx or "_*" in idx:
            add("medium", "role can search all indexes", name, "srchIndexesAllowed contains " + ", ".join(sorted(i for i in idx if i in ("*", "_*"))))
    if "sc_admin" in roles:
        sc = effective(roles, ["sc_admin"])[0]
        others = set()
        for name in roles:
            if name not in ADMIN_ROLES:
                others |= effective(roles, [name])[0]
        missing = sorted(others - sc)
        if missing:
            add("high", "sc_admin is missing capabilities granted to other roles", "sc_admin", ", ".join(missing[:20]))
    for u in users:
        if not u["roles"]:
            add("low", "user without role", u["name"], u["type"])
        caps, _, via = effective(roles, u["roles"])
        if "can_delete" in via or "delete_by_keyword" in caps:
            add("high", "user can delete indexed data", u["name"], "roles: " + ", ".join(u["roles"]))
        last = u.get("last_login")
        if u["type"] == "Splunk" and (not last or now - last > stale_days * 86400) and set(via) & set(ADMIN_ROLES):
            add("high", "inactive local admin account", u["name"], "last login " + (time.strftime("%Y-%m-%d", time.gmtime(last)) if last else "never"))
        elif u["type"] == "Splunk" and (not last or now - last > stale_days * 86400):
            add("low", "inactive local account", u["name"], "last login " + (time.strftime("%Y-%m-%d", time.gmtime(last)) if last else "never"))
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(out, key=lambda f: (order[f["severity"]], f["finding"], f["subject"]))


def load_users(entries):
    users = []
    for e in entries:
        c = e.get("content") or {}
        try:
            last = float(c.get("last_successful_login") or 0) or None
        except (TypeError, ValueError):
            last = None
        users.append({"name": e["name"], "type": c.get("type") or "Splunk", "roles": _list(c.get("roles")), "realname": c.get("realname"),
                      "email": c.get("email"), "last_login": last})
    return users
