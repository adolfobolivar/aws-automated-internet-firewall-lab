"""ECS attribution: IPS alert rule whose source is the ECS container association."""
import json, time, sys
from common import load_state, log, nfw, nsm, lq, save_raw, save_state
sys.argv = [sys.argv[0], "enforce"]
from tests import ECS_H, ecs_run  # noqa: E402

st = load_state(); out = {}
rules = ('alert tls @ECS_TASKS any -> any any (msg:"ECS task TLS"; sid:4101; rev:1;)\n'
         'alert http @ECS_TASKS any -> any any (msg:"ECS task HTTP"; sid:4102; rev:1;)\n')
try:
    if "ips:ecs-tag" not in st["IPS"]:
        st["IPS"]["ips:ecs-tag"] = nfw.create_rule_group(
            RuleGroupName="lab-ips-ecs-tag", Type="IPS", Capacity=10,
            IpsRuleGroup={"RulesSource": {"RulesString": rules},
                          "ReferenceSets": {"IPSetReferences": {"ECS_TASKS": {"ReferenceArn": st["CONTAINER_ASSOC"]}}}}
        )["RuleGroupResponse"]["RuleGroupArn"]
        save_state(st)
    out["ips_group"] = "created"
    if "lab-ips-ecs-tag" not in st["NSM"]:
        st["NSM"]["lab-ips-ecs-tag"] = nsm.create_rule(ruleName="lab-ips-ecs-tag", firewallType="IGW_FIREWALL",
            ruleType="INSPECTION", isPublished=True,
            configuration={"IpsRuleGroupEntry": {"ResourceArn": st["IPS"]["ips:ecs-tag"]}})["ruleArn"]
        save_state(st)
    p = nsm.get_policy(policyIdentifier=st["NSM"]["lab-egress"])
    ids = [x.get("ruleArn") or x.get("ruleIdentifier") for x in p["associatedTemplateAndRuleList"]]
    ids.append(st["NSM"]["lab-ips-ecs-tag"])
    nsm.update_policy(policyIdentifier=st["NSM"]["lab-egress"], updateToken=p["updateToken"], isPublished=True,
                      associatedTemplateAndRuleList=[{"ruleIdentifier": i} for i in ids])
    out["nsm"] = "attached"
    time.sleep(150)
    t0 = int(time.time() * 1000)
    out["ecs_task"] = ecs_run(ECS_H + "h https://example.com; h https://www.iana.org; h http://httpbin.org/get")
    time.sleep(180)
    out["alert_log_sid_4101_4102"] = lq("/nfwlab/alert", f"filter @timestamp >= {t0} and event.alert.signature_id in [4101,4102] "
                                        "| stats count(*) as n by event.src_ip, event.alert.signature, event.tls.sni, event.http.hostname", 900)
    out["alert_log_all_from_task"] = lq("/nfwlab/alert", f"filter @timestamp >= {t0} | stats count(*) as n by event.src_ip, "
                                        "event.alert.signature_id, event.alert.action, event.tls.sni", 900)
except Exception as e:
    out["error"] = str(e)
save_raw("enforce/ECS-attribution.txt", json.dumps(out, indent=1, default=str))
log(json.dumps(out, indent=1, default=str))
