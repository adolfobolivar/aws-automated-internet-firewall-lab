"""Policy revision 2: allow rules on the FIREWALL (next-gen) engine instead of IPS.

Enforce run 1 showed that FirewallDefaultAction=DROP with IPS-only pass rules blocks
everything (the TCP handshake is dropped before an SNI exists). FIREWALL-engine
domain lists and accept rules with AcceptPriorHooks accept the earlier hooks.
"""
import time
from common import LAB, load_state, log, nsm, save_state, save_raw

st = load_state(); N = st["NSM"]; RG = st["RG"]


def rule(name, cfg):
    if name not in N:
        N[name] = nsm.create_rule(ruleName=name, firewallType="IGW_FIREWALL", ruleType="INSPECTION",
                                  configuration=cfg, isPublished=True, tags={"lab": LAB})["ruleArn"]
        save_state(st)
    return N[name]


fw_allow = rule("lab-fw-allow-domains", {"FirewallRuleGroupEntry": {"Priority": 10, "ResourceArn": RG["fw:allow-domains"]}})
fw_scoped = rule("lab-fw-allow-scoped-b", {"FirewallRuleGroupEntry": {"Priority": 20, "ResourceArn": RG["fw:allow-scoped-b"]}})
fw_ports = rule("lab-fw-ports", {"FirewallRuleGroupEntry": {"Priority": 30, "ResourceArn": RG["fw:ports"]}})

keep = ["lab-mode", "lab-default-drop", "lab-stream-reject", "lab-alert-domains", "lab-logging"]
rules = [N[k] for k in keep] + [fw_allow, fw_scoped, fw_ports]
p = nsm.get_policy(policyIdentifier=N["lab-egress"])
t0 = time.time()
nsm.update_policy(policyIdentifier=N["lab-egress"], updateToken=p["updateToken"], isPublished=True,
                  associatedTemplateAndRuleList=[{"ruleIdentifier": a} for a in rules])
st["T_POLICY_V2"] = t0
save_state(st)
log("policy updated: IPS alert-domains + FIREWALL allow-domains/scoped-b/ports")
