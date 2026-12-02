"""Restore lab-egress to the full rule list (policy revision 2 + ECS attribution rule).
NSM update_policy replaces the whole list; get_policy returns entries keyed `ruleArn`."""
import time
from common import load_state, log, nsm, run, save_raw
st = load_state(); N = st["NSM"]
names = ["lab-mode", "lab-default-drop", "lab-stream-reject", "lab-alert-domains", "lab-logging",
         "lab-fw-allow-domains", "lab-fw-allow-scoped-b", "lab-fw-ports", "lab-ips-ecs-tag"]
p = nsm.get_policy(policyIdentifier=N["lab-egress"])
t0 = time.time()
nsm.update_policy(policyIdentifier=N["lab-egress"], updateToken=p["updateToken"], isPublished=True,
                  associatedTemplateAndRuleList=[{"ruleIdentifier": N[n]} for n in names])
out = run(st["A_I_PRIV1"], "t0=$(date +%s); while [ \"$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 https://example.com)\" = 000 ]; do "
          "[ $(($(date +%s)-t0)) -gt 900 ] && break; sleep 5; done; echo restored_after=$(($(date +%s)-t0))s", timeout=1000)
log(out, "total", round(time.time() - t0), "s")
save_raw("enforce/M4-restore.txt", f"full rule list re-applied; {out}; total {round(time.time()-t0)} s after save")
