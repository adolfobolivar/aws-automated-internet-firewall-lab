"""Print NSM sync status and IGW firewall status; with --wait, block until all Ready."""
import sys, time, json
from common import load_state, nsm, nfw, log, save_state, save_raw
st = load_state(); N = st["NSM"]
def snap():
    sync = nsm.list_resource_synchronization_statuses(deploymentIdentifier=N["lab-deploy"])
    sync.pop("ResponseMetadata", None)
    fws = nfw.list_firewalls(FirewallType="IGW_FIREWALL").get("Firewalls", [])
    det = []
    for f in fws:
        d = nfw.describe_firewall(FirewallArn=f["FirewallArn"], FirewallType="IGW_FIREWALL")
        det.append({"name": f["FirewallName"], "status": d["FirewallStatus"]["Status"],
                    "sync": {az: s.get("Config", {}) and s["Attachment"]["Status"] for az, s in d["FirewallStatus"].get("SyncStates", {}).items()},
                    "policy": d["Firewall"].get("FirewallPolicyArn")})
    return sync, det
while True:
    sync, det = snap()
    log(json.dumps([ (x.get("resourceArn","")[-30:], x.get("synchronizationStatus")) for x in sync.get("resourceSynchronizationStatuses", sync.get("statuses", []))] or sync)[:400])
    log(json.dumps(det, default=str)[:800])
    ready = det and len(det) >= 2 and all(d["status"] == "READY" for d in det)
    if ready or "--wait" not in sys.argv:
        if ready and "T_READY" not in st:
            st["T_READY"] = time.time(); st["S2_SECONDS"] = st["T_READY"] - st["T_DEPLOY"]; save_state(st)
            log("S2 provisioning seconds:", round(st["S2_SECONDS"]))
        save_raw("status.json", {"sync": sync, "firewalls": det})
        break
    time.sleep(30)
