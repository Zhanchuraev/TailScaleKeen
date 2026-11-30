"""Short-lived workers for Keenetic configuration and verified release installation.

The Go process owns the HTTP boundary and preview storage. Only its saved preview
is passed to apply. Stdin/stdout are anonymous pipes; secrets never enter argv.
"""
import hashlib
import json
import sys

from .accounts import password_check
from .core import Error
from .service import Service


def run(service, operation, data):
    if operation == "plan":
        revision = data.get("lan_revision")
        if data.get("action") == "lan_access" and revision is not None:
            policy = service.lan_access.current()
            canonical = json.dumps(policy, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
            if hashlib.sha256(canonical).hexdigest() != revision:
                raise Error("Правила доступа изменились после открытия страницы. Обновите список.", 409)
            revision = service.policy_revision(policy)
        preview = service.plan(data.get("action", ""), data.get("params", {}), revision)
        return {"public": preview, "private": service.plans[preview["id"]]}
    if operation == "apply":
        # The caller obtains this record exclusively from its in-memory map.
        service.remember_plan(data["id"], data["record"])
        return service.apply(data["id"])
    if operation == "validate-backup":
        service.ts.set_args(data)
        return True
    if operation == "native":
        return service.native.status()
    if operation == "egress":
        return service.egress.status()
    if operation == "lan-segments":
        return service.lan_access.segments()
    if operation == "lan-devices":
        return service.lan_access.devices_on_bridges(data.get("bridges", ["br0"]))
    if operation == "updates":
        return service.updater.check()
    if operation == "panel-updates":
        return service.panel_updater.check(data.get("fresh", False))
    if operation == "uninstall-plan":
        from .uninstall import Purger
        return Purger(service.state, service.runner).plan()
    if operation == "maintenance":
        failures = {}
        for name, task in (("panel_update", service.panel_updater.recover),
                           ("lan_access", service.maintain_lan_access),
                           ("policies", service.maintain_policies),
                           ("egress", service.maintain_egress)):
            try:
                task()
            except Exception as exc:
                failures[name] = type(exc).__name__
        return failures
    raise Error("Действие не найдено", 404)


def main():
    state = sys.argv[1]
    request = json.load(sys.stdin)
    service = None
    try:
        if request["operation"] == "legacy-password":
            data = request["data"]
            result = password_check(data["hash"], data["password"])
        else:
            service = Service(state)
            result = run(service, request["operation"], request["data"])
        response = {"result": result}
    except Error as exc:
        response = {"error": str(exc), "status": exc.status}
    except Exception:
        response = {"error": "Не удалось выполнить действие. Проверьте состояние перед повтором.", "status": 500}
    try:
        print(json.dumps(response, ensure_ascii=True), flush=True)
    finally:
        if service is not None and request["operation"] == "apply":
            # Jobs.start uses a background thread. Keep its process alive after
            # the first response so the dashboard can poll the on-disk receipt.
            with service.jobs.lock:
                pass


if __name__ == "__main__":
    main()
