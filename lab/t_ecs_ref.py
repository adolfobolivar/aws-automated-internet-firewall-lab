"""ECS-aware rule: allow www.iana.org only from running ECS tasks of the lab cluster.

The container association resolves task IPs; a FIREWALL rule group references it
through ReferenceSets.IPSetReferences and uses @ECS_TASKS as the source.
Expected: ECS task -> iana.org 200, EC2 instance in the same subnet -> 000.
"""
import json
import time

from common import ecs, load_state, log, nfw, nsm, run, save_raw, save_state
import sys; sys.argv = [sys.argv[0], "enforce"]  # tests.py reads the phase from argv
from tests import ECS_H, ecs_run  # noqa: E402

st = load_state()
out = {}

# long-running task so the association has something to resolve
if "ECS_LONG_TASK" not in st:
    r = ecs.run_task(cluster=st["ECS_CLUSTER"], taskDefinition=st["ECS_TASKDEF"], launchType="EC2",
                     networkConfiguration={"awsvpcConfiguration": {"subnets": [st["A_PRIV1"]], "securityGroups": [st["A_SG"]]}},
                     overrides={"containerOverrides": [{"name": "client", "command": ["sh", "-c", "sleep 86400"]}]})
    st["ECS_LONG_TASK"] = r["tasks"][0]["taskArn"]
    save_state(st)
    ecs.get_waiter("tasks_running").wait(cluster=st["ECS_CLUSTER"], tasks=[st["ECS_LONG_TASK"]])
time.sleep(60)
d = nfw.describe_container_association(ContainerAssociationArn=st["CONTAINER_ASSOC"])
out["resolved_cidr_count_with_running_task"] = d.get("ResolvedCidrCount")

rule = {"Action": "ACCEPT", "ActionScope": "FLOW", "Hook": "TLS_CLIENT_HELLO", "Protocol": "TLS",
        "SourceIPs": "@ECS_TASKS", "DestIPs": "any", "SourcePorts": "any", "DestPorts": "any",
        "RuleOptions": [{"Keyword": "tls.sni"}, {"Keyword": "content", "Settings": ['"www.iana.org"']},
                        {"Keyword": "startswith"}, {"Keyword": "endswith"},
                        {"Keyword": "sid", "Settings": ["4001"]}, {"Keyword": "msg", "Settings": ['"ECS tasks may reach iana"']}],
        "AlertEnabled": True, "AcceptPriorHooks": True}
try:
    if "fw:ecs-iana" not in st["RG"]:
        st["RG"]["fw:ecs-iana"] = nfw.create_rule_group(
            RuleGroupName="lab2-ecs-iana", Type="FIREWALL", Capacity=20,
            FirewallRuleGroup={"RulesSource": {"FirewallRules": [rule]},
                               "ReferenceSets": {"IPSetReferences": {"ECS_TASKS": {"ReferenceArn": st["CONTAINER_ASSOC"]}}}}
        )["RuleGroupResponse"]["RuleGroupArn"]
        save_state(st)
    out["rule_group"] = "created"
except Exception as e:
    out["rule_group"] = f"ERROR: {e}"

if out["rule_group"] == "created":
    try:
        if "lab-fw-ecs-iana" not in st["NSM"]:
            st["NSM"]["lab-fw-ecs-iana"] = nsm.create_rule(
                ruleName="lab-fw-ecs-iana", firewallType="IGW_FIREWALL", ruleType="INSPECTION", isPublished=True,
                configuration={"FirewallRuleGroupEntry": {"Priority": 40, "ResourceArn": st["RG"]["fw:ecs-iana"]}})["ruleArn"]
            save_state(st)
        p = nsm.get_policy(policyIdentifier=st["NSM"]["lab-egress"])
        lst = p["associatedTemplateAndRuleList"]
        if not any(x.get("ruleIdentifier", "").startswith(st["NSM"]["lab-fw-ecs-iana"].rsplit(":", 1)[0]) for x in lst):
            lst.append({"ruleIdentifier": st["NSM"]["lab-fw-ecs-iana"]})
            nsm.update_policy(policyIdentifier=st["NSM"]["lab-egress"], updateToken=p["updateToken"], isPublished=True,
                              associatedTemplateAndRuleList=[{"ruleIdentifier": x["ruleIdentifier"]} for x in lst
                                                             if "ruleIdentifier" in x])
        out["nsm"] = "rule attached to lab-egress"
        log("waiting 150 s for sync")
        time.sleep(150)
        out["ecs_task"] = ecs_run(ECS_H + "h https://www.iana.org; h https://example.com")
        out["ec2_same_subnet"] = run(st["A_I_PRIV1"], "h https://www.iana.org; h https://example.com")
    except Exception as e:
        out["nsm"] = f"ERROR: {e}"

save_raw("enforce/ECS-aware-rule.txt", json.dumps(out, indent=1, default=str))
log(json.dumps(out, indent=1, default=str))
