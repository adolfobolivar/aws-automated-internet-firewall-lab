"""M7 - switch the policy between MONITOR and ENFORCE and time when traffic changes.

Usage: python set_mode.py ENFORCE|MONITOR
Updates the NSM inspection rule `lab-mode`, then polls https://www.iana.org from
lab-a-private-1 every 5 s until the result flips (000 in ENFORCE, 200 in MONITOR).
"""
import sys
import threading
import time

from common import load_state, log, nsm, run, save_raw, save_state

st = load_state()
mode = sys.argv[1]
arn = st["NSM"]["lab-mode"]
want_blocked = mode == "ENFORCE"
loop = ("t0=$(date -u +%s); while true; do c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 https://www.iana.org); "
        f"if [ \"${{c:-000}}\" {'=' if want_blocked else '!='} 000 ]; then echo flipped_after=$(( $(date -u +%s) - t0 ))s code=$c; break; fi; "
        "[ $(( $(date -u +%s) - t0 )) -gt 1700 ] && echo no_flip && break; sleep 5; done")
res = {}
th = threading.Thread(target=lambda: res.setdefault("out", run(st["A_I_PRIV1"], loop, timeout=1800)))
th.start()
time.sleep(8)
r = nsm.get_rule(ruleIdentifier=arn)
t_save = time.time()
u = nsm.update_rule(ruleIdentifier=arn, updateToken=r["updateToken"], configuration={"PolicyMode": mode}, isPublished=True)
log("rule updated", mode, u.get("ruleArn", "")[-12:])

# NSM-side view: how long until the deployment reports IN_SYNC again
def sync_state():
    s = nsm.list_resource_synchronization_statuses(deploymentIdentifier=st["NSM"]["lab-deploy"])["resourceSynchronizationStatuses"]
    return {x["resourceArn"].rsplit("/", 1)[-1]: x["synchronizationStatus"] for x in s
            if x["resourceArn"].endswith((st["A_VPC"], st["B_VPC"]))}

seen = []
while th.is_alive():
    seen.append((round(time.time() - t_save), sync_state()))
    time.sleep(20)
th.join()
txt = f"mode={mode}\nrule saved at t=0\ninstance loop: {res.get('out')}\nNSM sync samples (seconds since save, status):\n" + \
      "\n".join(f"  {t}s {s}" for t, s in seen)
log(txt)
save_raw(f"M7-{mode}.txt", txt)
st["MODE"] = mode
save_state(st)
